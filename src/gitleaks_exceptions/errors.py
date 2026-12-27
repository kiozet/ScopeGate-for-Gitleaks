class EngineError(Exception):
    code = "ENGINE_ERROR"


class ContextError(EngineError):
    code = "CONTEXT_INVALID"


class PathError(EngineError):
    code = "PATH_INVALID"


class PolicyError(EngineError):
    code = "POLICY_INVALID"


class RegistryError(EngineError):
    code = "REGISTRY_INVALID"


class HMACKeyError(EngineError):
    code = "HMAC_KEY_INVALID"


class MatchError(EngineError):
    code = "MATCH_INVALID"


class ScannerError(EngineError):
    code = "SCANNER_INVALID"