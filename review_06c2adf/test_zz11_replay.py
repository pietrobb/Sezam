import pytest
from hypothesis import HealthCheck, reproduce_failure, settings
from hypothesis.stateful import get_state_machine_test
from tests.test_sync_state_machine import SecondAdminMachine, TeamLogMachine, loopback_server  # noqa
CASES = [
  (SecondAdminMachine, b'AXichY2xCgJBDERnrrWwU0QQQUGszsMDC0F44Kf4/99gslmxErPZ2Ulg54kXRy5m4CrbinIzVm+V1iZLmAUSJ6WuzDpM2k3cPXOfDk3tWKe5M7U3sniwY8vsX0QX70tUEcW5h+f5gG7mGc30L6/ixJIxfg5vVwoSGA=='),
  (TeamLogMachine, b'AXicY3CUdBRicARCBkdFKM0NJvWgPDEgFgGzZBytHS1R1EBIHaiYNohmhLCZHKUchRkdHRgYGBgZCANGBkcuR1GQRj6QEUCuoSOnozLYKHlHQagFMIu0GKC2GIAsYgTTDCAa2YWsjsZgFoitD2eZQdkgBNLCCACwhhnH'),
]
@pytest.mark.parametrize('i', range(len(CASES)))
def test_replay(loopback_server, i):
    M, blob = CASES[i]
    M.server = loopback_server
    t = get_state_machine_test(M, settings=settings(max_examples=300, stateful_step_count=25, deadline=None, derandomize=False, database=None, suppress_health_check=list(HealthCheck), print_blob=True))
    reproduce_failure('6.170.15', blob)(t)()
