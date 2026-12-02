class Rejected(Exception):
    """Request rejected with a stable API error code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
