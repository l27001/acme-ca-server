import asyncio
from typing import Literal

import httpx
import jwcrypto.jwk
from fastapi import status

from ..exceptions import ACMEException


async def check_challenge_is_fulfilled(*, domain: str, identifier_type: str, token: str, jwk: jwcrypto.jwk.JWK, new_nonce: str | None = None):
    for _ in range(3):
        err: Literal[False] | ACMEException
        try:
            async with httpx.AsyncClient(
                timeout=10,
                verify=False,
                http1=True,
                http2=False,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                host = f'[{domain}]' if identifier_type == 'ip' and ':' in domain else domain
                res = await client.get(f'http://{host}:80/.well-known/acme-challenge/{token}')
                if res.status_code == 200 and res.text.rstrip() == f'{token}.{jwk.thumbprint()}':
                    err = False
                else:
                    err = ACMEException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        exctype='incorrectResponse',
                        detail='presented token does not match challenge',
                        new_nonce=new_nonce,
                    )
        except httpx.ConnectTimeout:
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='connection', detail='timeout', new_nonce=new_nonce)
        except httpx.ConnectError:
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='dns', detail='could not resolve address', new_nonce=new_nonce)
        except Exception:
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='serverInternal', detail='could not validate challenge', new_nonce=new_nonce)
        if err is False:
            return
        await asyncio.sleep(3)
    raise err  # type: ignore[misc]
