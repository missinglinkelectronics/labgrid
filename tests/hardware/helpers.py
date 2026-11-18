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

import logging
import os
import subprocess

from labgrid.remote.common import Place


# prefix of the places created by the tests, unique per test run
PREFIX = f"lgtest-{os.environ.get('CI_JOB_ID', os.getpid())}"


def lgc(cmd: list[str] | str,
        place: str = None,
        wrapper: str = None,
        check: bool = True) -> subprocess.CompletedProcess:
    """ call labgrid-client with the given parameters

    important: call the python module not the binary to test the current code
               seen, not the code installed in some venv or the system

    :param str cmd: the command arguments
    :param str place: if set run the command for the given place
    :param str wrapper: if set run the command prefixed by the wrapper command
    :param bool check: if set subprocess.run will raise on exit code != 0
    """
    basecmd = []
    if wrapper:
        basecmd.append(wrapper)
    basecmd.extend(['python', '-m', 'labgrid.remote.client'])
    if type(cmd) is str:
        cmd = cmd.split()
    if place:
        if type(place) is str:
            basecmd.extend(['--place', place])
        else:
            basecmd.extend(['--place', place.name])
    cmdstr = " ".join(basecmd + cmd)

    try:
        proc = subprocess.run(basecmd + cmd, check=check,
                              capture_output=True, encoding="utf-8")
    except subprocess.CalledProcessError as e:
        logging.error(f"cmd: '{cmdstr}' failed with {e.returncode}.\n{e.stdout}\n{e.stderr}")
        raise e
    logging.debug(f"cmd: '{cmdstr}' returned {proc.returncode}\n{proc.stdout} {proc.stderr}")
    return proc


def get_matched_resources(place: Place, resources: {}) -> {}:
    """ get all resources the matchrule of the given place matches

    :param place: the place to match resources against
    :param resources: all currently exported resources
    """
    ret = []
    for exporter, groups in resources.items():
        for group_name, group in groups.items():
            for resource_name, resource in group.items():
                # the session keeps deleted resources with empty data
                if not resource.data.get('cls'):
                    continue
                match = (exporter, group_name, resource.cls, resource_name)
                if place.getmatch(match) is None:
                    continue
                # HACK: add match object into resource
                resource.match = match
                ret.append(resource)
    return ret


def filter_places_for_resources(places: [Place], resource: str):
    """Filter the list of places to only those useable for the given resource."""
    ret = []
    for p in places:
        if not hasattr(p, 'test_config'):
            continue
        if resource not in p.test_config:
            continue
        if resource not in [r.cls for r in p.matched_resources]:
            continue
        ret.append(p)
    return ret
