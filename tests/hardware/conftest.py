"""

Copyright (c)  Tobias Binkowski <tobias.binkowski@missinglinkelectronics.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import fnmatch
import logging
import os
import pytest
import time
import yaml

from labgrid.remote.client import start_session

from helpers import (filter_places_for_resources, get_matched_resources, lgc, package_client,
                     temp_places)


#
# fixtures
#
@pytest.fixture(scope="session", autouse=True)
def hardware_enabled(pytestconfig):
    """ the hardware tests need a coordinator with real places, only run them
    when a config is given (it may be empty) """
    if pytestconfig.getoption("--hardware") is None:
        pytest.skip("hardware tests not enabled (enable with --hardware <config.yaml>)")


@pytest.fixture(scope="session", autouse=True)
def client(pytestconfig, hardware_enabled):
    """ with --use-debs all tests use the client of the package """
    debs = pytestconfig.getoption("--use-debs")
    if debs and not os.path.isdir(debs):
        pytest.fail(f"package directory {debs} not found")
    if debs:
        with package_client(debs):
            yield
    else:
        yield


@pytest.fixture(scope="module")
def labgrid_session():
    """ labgrid object to gather live data of places and resources """
    session_container = {
        'address': os.environ.get("LG_COORDINATOR", "127.0.0.1:20408"),
    }

    def labgrid_background_worker(session_container: dict) -> None:
        """ worker to be run in a ThreadPoolExecutor """
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        session = start_session(session_container['address'], loop=loop)
        session_container['session'] = session
        loop.run_forever()

    # spawn backgroun thread, this must be a ThreadPoolExecutor as a normal
    # Thread from threading seems to miss some 'magic' to correctly run the
    # async loop.
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(labgrid_background_worker, session_container)

    # wait for session object available, the worker only returns on error
    for _ in range(50):
        if 'session' in session_container or future.done():
            break
        time.sleep(0.1)
    if 'session' not in session_container:
        executor.shutdown(wait=False, cancel_futures=True)
        if future.done() and future.exception():
            raise RuntimeError("failed to start labgrid session") from future.exception()
        raise TimeoutError("timeout while starting labgrid session")
    session = session_container['session']
    yield session
    # stop the loop from within its own thread, then wait for the worker
    session.loop.call_soon_threadsafe(session.loop.stop)
    executor.shutdown(wait=True)


@pytest.fixture(scope="module")
def hardware_config(pytestconfig, labgrid_session):
    """Hardware configuration to be used.

    The top level keys are the resource classes to test. Each entry has a
    list of places allowed to be used for it (can be *-globbed, the first free
    one is used) and optional settings for the test. A place entry can be a map
    to override settings for that place. The generic tests use any of the
    configured places.

    Example:

    NetworkQuartusUSBJTAG:
      wrapper: quartus-v24.1.sh
      places:
        - agilex5-1:
            image: designs/a5e-blink.sof
        - agilex7-*:
            image: designs/a7-blink.sof
            wrapper: quartus-v23.4.sh

    The merged settings of a resource are available in
    place.test_config[<resource class>].

    With --temp-exporter the places are replaced by temporary places using
    temporary exporters of the current code, with --use-debs of the packaged
    code (see temp_places).
    """
    with open(pytestconfig.getoption("--hardware")) as fp:
        config = yaml.safe_load(fp) or {}
    session_places = sorted(labgrid_session.places.values(), key=lambda p: p.name)
    places = {}  # keeps the order of the config

    for resource, entry in config.items():
        entry = entry or {}
        settings = {k: v for k, v in entry.items() if k != 'places'}
        for item in entry.get('places') or []:
            # a place entry is a name/glob or a map with overrides
            if isinstance(item, dict):
                pattern, override = next(iter(item.items()))
            else:
                pattern, override = item, None
            for place in session_places:
                if not fnmatch.fnmatch(place.name, pattern):
                    continue
                if not hasattr(place, 'test_config'):
                    place.test_config = {}
                # the first matching entry wins
                place.test_config.setdefault(resource, {**settings, **(override or {})})
                places[place.name] = place

    # filter out places acquired or reserved by others
    for place in places.values():
        if place.acquired is not None or place.reservation is not None:
            logging.warning(f"Not using place {place.name} as it is acquired or reserved")
    places = [p for p in places.values() if p.acquired is None and p.reservation is None]

    # inject matches into place.matched_resources
    for place in places:
        place.matched_resources = get_matched_resources(place, labgrid_session.resources)

    if pytestconfig.getoption("--temp-exporter"):
        debs = pytestconfig.getoption("--use-debs")
        with temp_places(labgrid_session, places, debs) as temp:
            yield temp
    else:
        yield places


@pytest.fixture(scope="module")
def place(hardware_config):
    """ some free place which is allowed to use """
    if not hardware_config:
        pytest.skip("No free place found in hardware config")
    place = hardware_config[0]
    logging.info(f"Using place {place.name} for fixture place")

    yield place


# The place fixtures are module scoped, so a place is set up (e.g. powered on)
# only once for all tests of a module using it. As a place can be used by
# several of them (e.g. for power and JTAG), they acquire it via acquire.

@pytest.fixture(scope="module")
def acquire(hardware_config):
    """ acquire a place once per module and release it at the end of the
    module (before hardware_config removes temporary places) """
    acquired = set()

    def _acquire(place):
        if place.name not in acquired:
            lgc("acquire", place)
            acquired.add(place.name)

    yield _acquire
    for name in acquired:
        lgc("release", name, check=False)


@pytest.fixture(scope="module", params=['AMTPowerPort', 'IPMIPowerPort', 'TasmotaPowerPort'])
def place_powerport(request, hardware_config, acquire):
    """ (place, resource class) with a powerport """
    places = filter_places_for_resources(hardware_config, request.param)
    if not places:
        pytest.skip(f"No place found valid for {request.param}")
    place = places[0]
    logging.info(f"Using place {place.name} for place_powerport[{request.param}]")

    acquire(place)
    yield place, request.param
    lgc("power off", place, check=False)


@pytest.fixture(scope="module")
def place_sdmux(hardware_config, acquire):
    """ place with a sd mux """
    places = filter_places_for_resources(hardware_config, 'NetworkUSBSDMuxDevice')
    if not places:
        pytest.skip("No place found valid for NetworkUSBSDMuxDevice")
    place = places[0]
    logging.info(f"Using place {place.name} for place_sdmux")

    acquire(place)
    yield place


@pytest.fixture(scope="module", params=['NetworkXilinxUSBJTAG', 'NetworkQuartusUSBJTAG'])
def place_jtag(request, hardware_config, acquire):
    """ (place, resource class) with a jtag programmer and a given configuration,
    powered on """
    places = filter_places_for_resources(hardware_config, request.param)
    if not places:
        pytest.skip(f"No place found valid for {request.param}")
    place = places[0]
    logging.info(f"Using place {place.name} for place_jtag[{request.param}]")

    acquire(place)
    lgc("power on", place)
    time.sleep(3)
    yield place, request.param
    lgc("power off", place, check=False)
