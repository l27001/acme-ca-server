import asyncio
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import status

from ..exceptions import ACMEException


class SerialNumberConverter:
    @staticmethod
    def int2hex(number: int):
        return hex(number)[2:].upper()

    @staticmethod
    def hex2int(number: str):
        return int(number, 16)


async def check_csr(csr_der: bytes, ordered_identifiers: list[tuple[str, str]], new_nonce: str | None = None):
    """
    check csr and return contained values
    """
    csr = await asyncio.to_thread(x509.load_der_x509_csr, csr_der)
    csr_pem_job = asyncio.to_thread(csr.public_bytes, serialization.Encoding.PEM)

    if not csr.is_signature_valid:
        raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badCSR', detail='invalid signature', new_nonce=new_nonce)

    san_ext = csr.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    dns_names = set(san_ext.value.get_values_for_type(x509.DNSName))
    ip_addrs_raw = san_ext.value.get_values_for_type(x509.IPAddress)
    ip_strs = set(str(ip) for ip in ip_addrs_raw)

    csr_values = dns_names | ip_strs

    subject_candidates = csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if subject_candidates:
        subject_value = subject_candidates[0].value
        csr_values.add(subject_value)
    elif not dns_names and not ip_addrs_raw:
        raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badCSR', detail='subject and SANs cannot be both empty', new_nonce=new_nonce)
    else:
        subject_value = next(iter(dns_names)) if dns_names else str(list(ip_addrs_raw)[0])

    ordered_values: set[str] = set()
    for id_type, id_value in ordered_identifiers:
        if id_type == 'ip':
            ordered_values.add(str(ipaddress.ip_address(id_value)))
        else:
            ordered_values.add(id_value)

    if csr_values != ordered_values:
        raise ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='badCSR', detail='identifiers in CSR does not match validated identifiers in ACME order', new_nonce=new_nonce)

    csr_pem: str = (await csr_pem_job).decode()
    return csr, csr_pem, subject_value, ordered_identifiers


async def parse_cert(cert_der: bytes):
    cert = await asyncio.to_thread(x509.load_der_x509_certificate, cert_der)
    return cert
