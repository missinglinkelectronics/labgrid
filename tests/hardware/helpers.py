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

import contextlib
import glob
import importlib.metadata
import logging
import os
import platform
import subprocess
import tempfile
import threading
import time

from labgrid.remote.common import Place


# prefix of the places and exporters created by the tests, unique per test run
PREFIX = f"lgtest-{os.environ.get('CI_JOB_ID', os.getpid())}"

# the client called by lgc, see package_client
CLIENT = ['python', '-m', 'labgrid.remote.client']


def lgc(cmd: list[str] | str,
        place: str = None,
        wrapper: str = None,
        check: bool = True,
        timeout: float = None) -> subprocess.CompletedProcess:
    """ call labgrid-client with the given parameters

    important: call the python module not the binary to test the current code
               seen, not the code installed in some venv or the system
               (with --use-debs the client of the package)

    :param str cmd: the command arguments
    :param str place: if set run the command for the given place
    :param str wrapper: if set run the command prefixed by the wrapper command
    :param bool check: if set subprocess.run will raise on exit code != 0
    :param float timeout: if set subprocess.run will raise after the timeout
    """
    basecmd = []
    if wrapper:
        basecmd.append(wrapper)
    basecmd.extend(CLIENT)
    if type(cmd) is str:
        cmd = cmd.split()
    if place:
        if type(place) is str:
            basecmd.extend(['--place', place])
        else:
            basecmd.extend(['--place', place.name])
    cmdstr = " ".join(basecmd + cmd)

    try:
        proc = subprocess.run(basecmd + cmd, check=check, timeout=timeout,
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


#
# temporary exporter
#
# With --temp-exporter the configured places are not used directly. Instead
# for each place:
#  - the place is reserved, so nobody can acquire it while its resources are
#    used via the temporary exporter
#  - on each exporter host of the place resources the current code is
#    installed into a temporary venv and an exporter is started with the
#    place resources copied from the config of the running exporter
#  - with --use-debs the venv of the labgrid-base package for the
#    release of the host is extracted instead (not installed), to test the
#    packaged code and dependencies
#  - a temporary place matching those resources is used for the tests
#
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]

# runs on the exporter host to copy the place resources from the config of
# the running exporter with the given name
EXTRACT_CONFIG = r"""
import os, socket, sys
from labgrid.remote.config import ResourceConfig
from labgrid.util.yaml import dump

name, out, wanted = sys.argv[1], sys.argv[2], sys.argv[3:]
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            args = f.read().decode().split("\0")[:-1]
    except OSError:
        continue
    # the exporter script directly or via python, not e.g. 'service labgrid-exporter status'
    is_script = any(os.path.basename(a) == "labgrid-exporter" for a in args[:2])
    if not (is_script or args[1:3] == ["-m", "labgrid.remote.exporter"]):
        continue
    exporter = socket.gethostname()
    for i, a in enumerate(args):
        if a in ("-n", "--name"):
            exporter = args[i + 1]
        elif a.startswith("--name="):
            exporter = a.split("=", 1)[1]
    if exporter == name:
        config = args[-1]
        break
else:
    sys.exit(f"no running exporter {name} found")
if not os.path.isabs(config):
    sys.exit(f"config path {config} of exporter {name} is not absolute")

env = {"env": os.environ, "isolated": False, "hostname": socket.gethostname(), "name": name}
data = ResourceConfig(config, env).data
result = {}
for item in wanted:
    group, resource = item.split("/")
    result.setdefault(group, {})[resource] = data[group][resource]
with open(out, "w") as f:
    dump(result, f)
"""


def ssh(host: str, cmd: str, check: bool = True, **kwargs) -> subprocess.CompletedProcess:
    """ run a shell command on the given host """
    logging.debug(f"ssh {host}: {cmd}")
    proc = subprocess.run(["ssh", *SSH_OPTS, host, cmd],
                          capture_output=True, encoding="utf-8", **kwargs)
    if check and proc.returncode:
        raise RuntimeError(f"ssh {host} '{cmd}' failed with {proc.returncode}:\n{proc.stdout}\n{proc.stderr}")
    return proc


def source_archive(directory: str) -> str:
    """ create an archive of the committed code (HEAD) and return its path

    the wheel can not be used on the exporter host as it contains C extensions
    for the python version of the test runner
    """
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    archive = os.path.join(directory, "labgrid.tar")
    subprocess.run(["git", "-C", root, "archive", "-o", archive, "HEAD"], check=True)
    return archive


def find_package(debs: str, release: str, host: str) -> str:
    """ return the path of the labgrid-base package for the release """
    packages = glob.glob(os.path.join(debs, release, "labgrid-base_*.deb"))
    if len(packages) != 1:
        raise RuntimeError(f"expected one labgrid-base package for {release} of {host} "
                           f"in {debs}, found {packages}")
    logging.info(f"Using {packages[0]} on {host}")
    return packages[0]


@contextlib.contextmanager
def package_client(debs: str):
    """ use the client of the labgrid-base package for the release of this
    host in lgc, extracted like for the temporary exporters
    """
    global CLIENT
    release = platform.freedesktop_os_release()["VERSION_CODENAME"]
    package = find_package(debs, release, platform.node())
    default = CLIENT
    with tempfile.TemporaryDirectory() as tmpdir:
        subprocess.run(["dpkg-deb", "-x", package, tmpdir], check=True)
        CLIENT = [f"{tmpdir}/opt/venvs/labgrid/bin/python", '-m', 'labgrid.remote.client']
        try:
            yield
        finally:
            CLIENT = default


class TempExporter:
    """ exporter of the current code on the host of an original exporter """

    def __init__(self, exporter: str, host: str):
        self.exporter = exporter
        self.host = host
        self.name = f"{PREFIX}-{exporter}"
        self.resources = []  # 'group/name' of the resources to export
        self.dir = None

    def copy(self, source: str, name: str):
        subprocess.run(["scp", "-q", *SSH_OPTS, source, f"{self.host}:{self.dir}/{name}"],
                       check=True)

    def install_source(self, archive: str) -> str:
        """ install the source archive into a venv, return the path of its python """
        self.copy(archive, "labgrid.tar")
        # there is no git repo, so the version must be passed to setuptools_scm
        version = importlib.metadata.version("labgrid")
        ssh(self.host, f"cd {self.dir} && mkdir src && tar -xf labgrid.tar -C src && "
                       f"python3 -m venv venv && SETUPTOOLS_SCM_PRETEND_VERSION={version} "
                       f"venv/bin/pip install -q './src[dev]'")
        return f"{self.dir}/venv/bin/python"

    def extract_package(self, debs: str) -> str:
        """ extract the labgrid-base package for the release of the host,
        return the path of the python of its venv

        the venv works from any path when its python is called directly, its
        scripts would need the installed path /opt/venvs/labgrid
        """
        release = ssh(self.host, ". /etc/os-release && echo $VERSION_CODENAME").stdout.strip()
        package = find_package(debs, release, self.host)
        self.copy(package, "labgrid-base.deb")
        ssh(self.host, f"cd {self.dir} && dpkg-deb -x labgrid-base.deb root")
        return f"{self.dir}/root/opt/venvs/labgrid/bin/python"

    def start(self, source: str):
        """ source is the archive of the code or the directory of the packages """
        logging.info(f"Starting exporter {self.name} on {self.host} for {self.resources}")
        self.dir = ssh(self.host, "mktemp -d --tmpdir labgrid-test.XXXXXX").stdout.strip()
        if os.path.isdir(source):
            python = self.extract_package(source)
        else:
            python = self.install_source(source)
        ssh(self.host, f"{python} - {self.exporter} {self.dir}/exporter.yaml "
                       + " ".join(self.resources), input=EXTRACT_CONFIG)
        logging.info(ssh(self.host, f"cat {self.dir}/exporter.yaml").stdout)
        # only background the exporter itself (a backgrounded subshell would
        # keep the ssh connection open), the timeout stops it in case the
        # teardown is never run
        coordinator = os.environ.get("LG_COORDINATOR", "127.0.0.1:20408")
        ssh(self.host, f"cd {self.dir} || exit 1; LG_COORDINATOR={coordinator} nohup timeout 3h "
                       f"{python} -m labgrid.remote.exporter --name {self.name} exporter.yaml "
                       f"> exporter.log 2>&1 < /dev/null & echo $! > {self.dir}/exporter.pid")

    def wait(self, session, timeout: int = 60):
        """ wait until all resources are known to the coordinator """
        for _ in range(timeout):
            groups = session.resources.get(self.name, {})
            exported = [f"{g}/{n}" for g, group in groups.items()
                        for n, r in group.items() if r.data.get('cls')]
            if all(r in exported for r in self.resources):
                return
            time.sleep(1)
        raise TimeoutError(f"exporter {self.name} did not export {self.resources}")

    def stop(self):
        if not self.dir:
            return
        ssh(self.host, f"kill $(cat {self.dir}/exporter.pid)", check=False)
        time.sleep(2)
        # keep the log, e.g. as CI artifact
        with open(f"{self.name}.log", "w") as f:
            f.write(ssh(self.host, f"cat {self.dir}/exporter.log", check=False).stdout)
        ssh(self.host, f"rm -rf {self.dir}", check=False)
        self.dir = None


class Reservation:
    """ reservation of a place, refreshed in the background until canceled

    raises TimeoutError if the place is not allocated within the timeout,
    e.g. as someone else acquired or reserved it meanwhile
    """

    def __init__(self, place: str, timeout: int = 10):
        out = lgc(f"reserve --shell name={place}").stdout
        self.token = out.strip().split("=", 1)[1]
        try:
            lgc(f"wait {self.token}", timeout=timeout)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
            # do not leave a waiting reservation behind, it would be allocated later
            lgc(f"cancel-reservation {self.token}", check=False)
            raise TimeoutError(f"reservation of place {place} not allocated") from e
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.refresh, daemon=True)
        self.thread.start()

    def refresh(self):
        # the coordinator expires reservations after 60s without a poll
        while not self.stopped.wait(20):
            lgc(f"wait {self.token}", check=False, timeout=60)

    def cancel(self):
        self.stopped.set()
        self.thread.join()
        lgc(f"cancel-reservation {self.token}", check=False)


def wait_for_place(session, name: str, timeout: int = 10) -> Place:
    """ wait until the session knows the place with its matches """
    for _ in range(timeout * 10):
        place = session.places.get(name)
        if place and place.matches:
            return place
        time.sleep(0.1)
    raise TimeoutError(f"place {name} not found")


@contextlib.contextmanager
def temp_places(session, places: [Place], debs: str | None = None):
    """ replace the given places by temporary places using temporary exporters

    the exporters run the current code, or with debs the content of the
    packages in that directory
    """
    # without any matched resources there is nothing to export
    for place in places:
        if not place.matched_resources:
            logging.warning(f"Not using place {place.name} as no resources match")
    places = [p for p in places if p.matched_resources]

    with contextlib.ExitStack() as cleanup, tempfile.TemporaryDirectory() as tmpdir:
        source = debs or source_archive(tmpdir)

        # reserve the places and collect the resources per exporter, skip
        # places which can not be reserved
        exporters = {}
        reserved = []
        for place in places:
            try:
                cleanup.callback(Reservation(place.name).cancel)
            except TimeoutError as e:
                logging.warning(f"Not using place {place.name}: {e}")
                continue
            reserved.append(place)
            for resource in place.matched_resources:
                exporter, group, _, name = resource.match
                if exporter not in exporters:
                    exporters[exporter] = TempExporter(exporter, resource.params['extra']['proxy'])
                exporters[exporter].resources.append(f"{group}/{name}")
        places = reserved

        for exporter in exporters.values():
            cleanup.callback(exporter.stop)
            exporter.start(source)
        for exporter in exporters.values():
            exporter.wait(session)

        # create the temporary places matching the same resources
        temp = []
        for place in places:
            name = f"{PREFIX}-{place.name}"
            lgc("delete", name, check=False)
            lgc("create", name)
            cleanup.callback(lgc, "delete", name, check=False)
            for resource in place.matched_resources:
                exporter, group, cls, rname = resource.match
                pattern = f"{exporters[exporter].name}/{group}/{cls}/{rname}"
                rename = place.getmatch(resource.match).rename
                if rename:
                    lgc(f"add-named-match {pattern} {rename}", name)
                else:
                    lgc(f"add-match {pattern}", name)
            temp_place = wait_for_place(session, name)
            temp_place.test_config = place.test_config
            temp_place.matched_resources = get_matched_resources(temp_place, session.resources)
            logging.info(f"Using place {name} instead of {place.name}")
            temp.append(temp_place)

        yield temp
