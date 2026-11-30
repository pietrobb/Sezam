import pytest
from hypothesis import HealthCheck, reproduce_failure, settings
from hypothesis.stateful import get_state_machine_test
from tests.test_sync_state_machine import SecondAdminMachine, TeamLogMachine, loopback_server  # noqa
CASES = [
  (SecondAdminMachine, b'AXicZZFLC8JADIQzelEsVOhBPAk+wFdFUCoiVgYf+G/8/zeTdLfFym632dn2yyQr/DADF0Ifwru9YdHRVqEvOtcwpeAVKkBHmBK3AoTABGY8sWZtUPFV71pwCdn64AgEWFa0BlnhIzbocMFCJpwF8BA8gPsqOeTXV2OsDehzLHxb7p2aYkd4M7PqcG61alPyiIz/tJD/zAGnBlh6bS+xopWbcuWNMNNP1A3t6aNZJiz0K0tegttgQc+9b6nWxYedx8txOeHZybnv8QVWjCN8'),
  (SecondAdminMachine, b'AXichZBPC8IwDMXzNkQUxeHUgzcPHlT04vwDw8NjCH4bv//NvK5OsQdpaF7T5pc0xidLcG0My9jIQ6rSbgyb2xaKnHmDB+Armr2PBkShAEte2LF2aPkezyXqWA1gjxkrz0UChazzH7gEl2wcndOJUxVxvwjIQndzFzOe1PEACZwr9WUc8eHinj74W33MTfuBIzhUA8bM2AcnmmaBr1n88Hjw/3rtfcy5QsPw8bwAOAEcag=='),
  (SecondAdminMachine, b'AXicXVDLCgJBDGt29eDBgyyKguJBFFZBLz5YRDEo+Dn+/82mM6siLdNOaJrMGF+swKUxwnhXhbq9TmMcnmsIOfICB+CR09qrAbkRwIonfnZtkPY7Xqo5ZzWA9Veuy4VfjNcM9cVy6gC/gq1m0uKWwemBo1h54w6ccpg4/0ahDMMBskls/4JGooVxzq3MFWFuHI1bLFV9asaHscNCpJIry09U5CfVX3Yy1Ijg48/4SHUHTnzkDfDKIuI='),
  (SecondAdminMachine, b'AXiclY67CgJBDEUTZ8EHLMKuIPgoBBXUQqwW7Q6r+Dn+f2eSGbttnEced8i5I3xolYMQW+hL3iDKhJWqSqzIFjQrGqcES8y5MRIevJwwdsbZZG8quyrUBb1AlcYkb/Zcsnd0W6o/XI3Z0OVZN3gKyerkzj9o8oc1J2XGUYe4Q9iWe0bulM4x8bs6pCnXjLZ6Wf799iH5AgXtG3o='),
  (SecondAdminMachine, b'AXicRY1BCoNQDEQzduWu4KoH6KIKRVDsopTycONtvP+uiT/1k5BMhvDG2OnE3TjKWGMr1BzTOIZ3r3AWPnJDXtn2P01KEQYdL07WoMJ3/xLinWkSj/pyFZMYC6bE1IQakUrp03IztmA9HU9jfIOpH1gnEag='),
  (SecondAdminMachine, b'AXicbY6xCsJQDEXvfVAHN9utLg6K0E0QSweHg/6P/7+ZvL46SUJyckPCFR8GcxE1xCu7k+5ZRS2Rk1N58HQIjmipbZTdIAUGZn5fz8wrm1hdTd/wyJ6DKCsvSUWp1LPciLfoqDRyYsf438FmoXmIRs+N8gXAChPO'),
  (TeamLogMachine, b'AXicVZDNCsIwEIRnWkX8QT2q1IOKaFFERcSLwuhT+P4v4k4aCmZhk50ks18CfVUCmkIR0FV96gkVLm7UnCq1QAxGRG5Smhq1XeihTmOxSVa1XUJ+URMNk/Rxl66X0BreXFFbi1QB7eC8DB0a+N7dFhWkaOmtEcP9IrWdWxz+0Zg1icyVxtob4JQ7zahjInpDPXOc85NrH6AhoYPBklo1/1NkEvIH4zUb3w=='),
  (TeamLogMachine, b'AXiclY9BCsJAFEOTKiKuKgguCm7cimARRF3IUwSv4P0vYqbTHkD+8GeSfJL54stMohUp0aeJJwvm5iQ7UB5OfVQw0vZETrrZcsZYHAbDezEO2nE0D1XpKhoa0bE06wIyeSliyA+rfOMdz//DO251j72zwmuMiz2bXD9vdxJJ'),
  (TeamLogMachine, b'AXicLY05DsJQDERnSEWDkEhLQ5UCoQBFxCLBE8sduP9FsJ0vSx4vz2Pxo5NYiwhxiiRewtldUy3OrV81PYgudWN6sRAXs48i2S1jUjG8pWfoUM5feX7xNjs1N+XFVNzsvDTPdnY3R5CLDa39mJ9j9EloSKyqB/4Dpr8Ywg=='),
]
@pytest.mark.parametrize('i', range(len(CASES)))
def test_replay(loopback_server, i):
    M, blob = CASES[i]
    M.server = loopback_server
    t = get_state_machine_test(M, settings=settings(max_examples=300, stateful_step_count=25, deadline=None, derandomize=False, database=None, suppress_health_check=list(HealthCheck), print_blob=True))
    reproduce_failure('6.170.15', blob)(t)()
