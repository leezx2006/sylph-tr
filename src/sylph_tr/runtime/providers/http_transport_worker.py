"""One HTTP exchange for an owned, cancellable provider subprocess.

The request (including authentication) enters through stdin only. No files or
shell are used, and failures never echo headers, request bodies or credentials.
Only the parent interprets the provider response and owns retry/accounting.
"""
import base64
import json
import sys
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


def main():
    request = json.load(sys.stdin)
    outgoing = Request(request['url'], data=base64.b64decode(request['body']),
                       headers=request['headers'], method='POST')
    try:
        with urlopen(outgoing, timeout=request['timeout']) as response:
            envelope = {'body': base64.b64encode(response.read()).decode('ascii')}
    except HTTPError as exc:
        envelope = {'http_status': exc.code, 'body': base64.b64encode(exc.read()).decode('ascii')}
    except (URLError, TimeoutError, OSError) as exc:
        envelope = {'transport_error': type(exc).__name__}
    json.dump(envelope, sys.stdout)


if __name__ == '__main__':
    main()
