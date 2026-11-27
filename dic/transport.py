import httpx

from dic.config import API_KEY, PEER_HOST, get_domain_config


class Transport:
    def fetch(self, domain: str, hash_hex: str):
        """Return {'kind', 'payload'} or None."""
        raise NotImplementedError


class NullTransport(Transport):
    def fetch(self, domain, hash_hex):
        return None


class HttpTransport(Transport):
    def __init__(self, host=None, api_key=None, timeout=5.0):
        self.host = host or PEER_HOST
        self.api_key = api_key if api_key is not None else API_KEY
        self.timeout = timeout

    def fetch(self, domain, hash_hex):
        url = f"http://{self.host}:{get_domain_config(domain)['port']}/peer/blob/{hash_hex}"
        headers = {"X-API-Key": self.api_key} if self.api_key else {}
        try:
            response = httpx.get(url, headers=headers, timeout=self.timeout)
        except httpx.HTTPError:
            return None                      # peer offline: caller retries later
        return response.json() if response.status_code == 200 else None


class InProcessTransport(Transport):

    def __init__(self):
        self.controllers = {}
        self.offline = set()

    def register(self, controller):
        self.controllers[controller.domain] = controller

    def fetch(self, domain, hash_hex):
        controller = self.controllers.get(domain)
        if controller is None or domain in self.offline:
            return None
        return controller.serve_blob(hash_hex)
