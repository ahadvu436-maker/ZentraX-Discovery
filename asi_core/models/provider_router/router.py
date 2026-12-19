class ModelRouter:
    def __init__(self): self._providers = {}
    def register(self, name, provider):
        if not name or name in self._providers: raise ValueError("provider name must be unique")
        self._providers[name] = provider
    def complete(self, name, messages):
        if name not in self._providers: raise LookupError("provider is not registered")
        return self._providers[name].complete(messages)