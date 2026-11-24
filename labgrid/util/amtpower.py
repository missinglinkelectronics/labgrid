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

# Power control of a PC via Intel AMT (WS-Management over HTTP).
#
# Uses the WS-Management requests of the amt module (pip install labgrid[amt]),
# but sends them itself to use a timeout, to raise on errors and to retry.
#
# Retrying matters, as AMT is flaky: e.g. the AMT 8 firmware rejects concurrent
# requests (from the exporter polling and a client) with 401 Unauthorized, and
# AMT is unreachable for a few seconds when the OS resets the shared NIC.

import logging
import random
import time
from xml.etree import ElementTree

import requests
from requests.auth import HTTPDigestAuth

CIM = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/"
POWER_SERVICE = CIM + "CIM_PowerManagementService"
POWER_STATUS = CIM + "CIM_AssociatedPowerManagementService"

RETRIES = 5


class AMTError(Exception):
    pass


def _wsman():
    try:
        import amt.wsman  # pylint: disable=import-outside-toplevel
    except ImportError as e:
        raise AMTError("the amt module is missing, install labgrid[amt]") from e
    return amt.wsman


def _request(host, password, payload, timeout):
    """Send the payload (a function of the URI) and return the response,
    retry on errors."""
    uri = f"http://{host}:16992/wsman"
    for attempt in range(1, RETRIES + 1):
        try:
            resp = requests.post(uri, data=payload(uri), timeout=timeout,
                                 auth=HTTPDigestAuth("admin", password),
                                 headers={"content-type": "application/soap+xml;charset=UTF-8"})
            resp.raise_for_status()
            return ElementTree.fromstring(resp.content)
        except requests.RequestException as e:
            if attempt == RETRIES:
                raise AMTError(f"AMT request to {host} failed: {e}") from e
            logging.debug("AMT request to %s failed (attempt %d): %s", host, attempt, e)
            # random, to not collide again with a concurrent request
            time.sleep(random.uniform(0.5, 2.0))
    raise AssertionError("not reached")


def _value(doc, ns, key):
    element = doc.find(f".//{{{ns}}}{key}")
    if element is None:
        raise AMTError(f"no {key} in the AMT response")
    return element.text


def get_power(host, password, timeout=30):
    """Return the power state: on, off, standby, hibernate or unknown."""
    wsman = _wsman()
    doc = _request(host, password, lambda uri: wsman.get_request(uri, POWER_STATUS), timeout)
    return wsman.friendly_power_state(_value(doc, POWER_STATUS, "PowerState"))


def set_power(host, password, state, timeout=30):
    """Request a power state: on, off or reboot."""
    wsman = _wsman()
    doc = _request(host, password, lambda uri: wsman.power_state_request(uri, state), timeout)
    ret = int(_value(doc, POWER_SERVICE, "ReturnValue"))
    if ret == 0:
        return
    # AMT refuses to change to the current state (e.g. off when already off)
    # or to reboot a PC which is off
    current = get_power(host, password, timeout)
    if current == state:
        return
    if state == "reboot" and current == "off":
        set_power(host, password, "on", timeout)
        return
    raise AMTError(f"AMT power {state} of {host} failed with {ret} (power is {current})")
