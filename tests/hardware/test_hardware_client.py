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

import subprocess
import time
import uuid

from helpers import PREFIX, lgc


def test_no_parameters():
    stderr = lgc("").stderr.splitlines()
    assert len(stderr) != 0, "no help output"


def test_version():
    lgc("version")


def test_list_places(labgrid_session):
    places = lgc("places").stdout
    for place in labgrid_session.places.keys():
        assert place in places


def test_list_resources(labgrid_session):
    # TODO: some checking as for places
    lgc("resources")


def test_place_show(place):
    info = lgc("show", place).stdout.splitlines()
    assert info[0] == f"Place '{place.name}':"


def test_acquire_release(place):
    lgc("acquire", place)
    assert place.acquired is not None, "failed to acquire place"
    lgc("release", place)
    assert place.acquired is None, "failed to release place"


def test_create_delete_place():
    name = f"{PREFIX}-place"
    lgc("create", name)
    try:
        lgc("set-tags test=lgtest", name)
        lgc("set-comment lgtest comment", name)
        info = lgc("show", name).stdout
        assert "tags: test=lgtest" in info
        assert "comment: lgtest comment" in info
        lgc("acquire", name)
        lgc("release", name)
    finally:
        lgc("delete", name, check=False)
    assert name not in lgc("places").stdout


def test_sdmux(place_sdmux):
    for mode in ["host", "dut"]:
        lgc(f"sd-mux {mode}", place_sdmux)
        assert lgc("sd-mux get", place_sdmux).stdout.strip() == mode


def test_sdmux_write_files(place_sdmux, tmp_path):
    """ copy a hidden file to the first partition of the sd card and read it back """
    content = f"labgrid test {uuid.uuid4()}\n"
    source = tmp_path / "labgrid-test"
    source.write_text(content)

    lgc("sd-mux host", place_sdmux)
    try:
        lgc(f"write-files -T {source} /.labgrid-test", place_sdmux)

        # there is no client command to read files, so mount the partition
        # on the exporter host like write-files does
        resource = [r for r in place_sdmux.matched_resources if r.cls == 'NetworkUSBSDMuxDevice'][0]
        device = resource.params['path'] + "1"
        script = (f"m=$(udisksctl mount --no-user-interaction -b {device} | sed -n 's/^Mounted .* at //p' | sed 's/\\.$//') && "
                  f"cat \"$m/.labgrid-test\"; udisksctl unmount --no-user-interaction -b {device} > /dev/null")
        readback = subprocess.run(["ssh", resource.params['host'], script],
                                  capture_output=True, encoding="utf-8", timeout=60)
        assert readback.stdout == content, readback.stderr
    finally:
        lgc("sd-mux dut", place_sdmux)


def test_power(place_powerport):
    place, resource = place_powerport
    fmt = "power for place {} is {}"
    str_on = fmt.format(place.name, "on")
    str_off = fmt.format(place.name, "off")

    def poll_power_get(exp: str, timeout: int = 20) -> bool:
        for _ in range(timeout):
            try:
                if exp in lgc("power get", place).stdout:
                    return True
            except Exception:
                pass
            time.sleep(1)
        return False

    lgc("power off", place)
    assert poll_power_get(str_off), "Power did not turn off in time"
    lgc("power on", place)
    assert poll_power_get(str_on), "Power did not turn on in time"
    # WORKAROUND: AMT of some machines is flaky when powercycled too fast and
    # then is just not accessible, so just give those a chance.
    # In real-world usage this normally does not happen at all as it makes no
    # sense to cycle a PC that quick.
    if resource == "AMTPowerPort":
        time.sleep(30)
    lgc("power off", place)
    assert poll_power_get(str_off), "Power did not turn off in time"


def test_jtag(place_jtag):
    place, resource = place_jtag
    config = place.test_config[resource]
    assert 'wrapper' in config
    assert 'image' in config
    if resource == 'NetworkXilinxUSBJTAG':
        cmd = f"xlx program-bitstream {config['image']}"
    elif resource == 'NetworkQuartusUSBJTAG':
        cmd = f"intel program-bitstream {config['image']}"
    # retry as the cable and the JTAG chain may come up late after power on
    for _ in range(10):
        proc = lgc(cmd, place, wrapper=config['wrapper'], check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            break
        time.sleep(3)
    assert proc.returncode == 0, f"{cmd} failed:\n{proc.stdout}\n{proc.stderr}"
    assert proc.stdout.strip(), f"{cmd} returned no output"
