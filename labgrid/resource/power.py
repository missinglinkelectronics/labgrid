import attr

from ..factory import target_factory
from .common import Resource


@target_factory.reg_resource
@attr.s(eq=False)
class NetworkPowerPort(Resource):
    """The NetworkPowerPort describes a remotely switchable PowerPort

    Args:
        model (str): model of the external power switch
        host (str): host to connect to
        index (str): index of the power port on the external switch
    """
    model = attr.ib(validator=attr.validators.instance_of(str))
    host = attr.ib(validator=attr.validators.instance_of(str))
    index = attr.ib(validator=attr.validators.instance_of(str),
                    converter=lambda x: str(int(x)))


@target_factory.reg_resource
@attr.s(eq=False)
class PDUDaemonPort(Resource):
    """The PDUDaemonPort describes a port on a PDU accessible via PDUDaemon

    Args:
        host (str): name of the host running the PDUDaemon
        pdu (str): name of the PDU in the configuration file
        index (int): index of the power port on the PDU
    """
    host = attr.ib(validator=attr.validators.instance_of(str))
    pdu = attr.ib(validator=attr.validators.instance_of(str))
    index = attr.ib(validator=attr.validators.instance_of(int), converter=int)


@target_factory.reg_resource
@attr.s(eq=False)
class AMTPowerPort(Resource):
    """The AMTPowerPort describes an Intel AMT power controllable PC with BMC

    Args:
        host (str): hostname or ip the AMT interface of the PC is reachable
        password (str): password to use for AMT login
        timeout (int): timeout of each AMT request (failed ones are retried)
        polling (int): interval to poll resource in exporter (disabled if 0)
    """
    host = attr.ib(validator=attr.validators.instance_of(str))
    password = attr.ib(validator=attr.validators.instance_of(str))
    timeout = attr.ib(default=30, validator=attr.validators.instance_of(int))
    polling = attr.ib(default=0, validator=attr.validators.instance_of(int))


@target_factory.reg_resource
@attr.s(eq=False)
class IPMIPowerPort(Resource):
    """The IPMIPowerPrt describes an IPMI controllable PC with BMC

    Args:
        host (str): hostname or ip the IPMI interface of the PC is reachable
        username (str): username to use for IPMI login
        password (str): password to use for IPMI login
        timeout (int): time to wait for command to finish
        polling (int): interval to poll resource in exporter (disabled if 0)
        args (str): extra args to prepend the command with
    """
    host = attr.ib(validator=attr.validators.instance_of(str))
    username = attr.ib(validator=attr.validators.instance_of(str))
    password = attr.ib(validator=attr.validators.instance_of(str))
    timeout = attr.ib(default=5, validator=attr.validators.instance_of(int))
    polling = attr.ib(default=0, validator=attr.validators.instance_of(int))
    args = attr.ib(default="", validator=attr.validators.instance_of(str))
