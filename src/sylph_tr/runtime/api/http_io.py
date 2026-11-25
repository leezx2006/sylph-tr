"""Socket reads with an absolute request deadline, including slow trickles."""
import io
import time


class DeadlineSocketReader(io.RawIOBase):
    def __init__(self, connection, seconds):
        super().__init__()
        self.connection = connection
        self.deadline = time.monotonic() + seconds

    def readable(self):
        return True

    def shorten(self, seconds):
        self.deadline = min(self.deadline, time.monotonic() + seconds)

    def readinto(self, buffer):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP request read deadline exhausted")
        self.connection.settimeout(remaining)
        return self.connection.recv_into(buffer)
