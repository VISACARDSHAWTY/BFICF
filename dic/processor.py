from dic.controller import DomainController
from dic.transport import HttpTransport

_controllers = {}


def get_controller(domain: str) -> DomainController:
    domain = domain.upper()
    if domain not in _controllers:
        _controllers[domain] = DomainController(domain, transport=HttpTransport())
    return _controllers[domain]


def process_incident(incident, domain: str, controller: DomainController | None = None) -> dict:
    return (controller or get_controller(domain)).register_incident(incident)
