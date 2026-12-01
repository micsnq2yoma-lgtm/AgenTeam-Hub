"""Regenerate acs3_vector.txt for `matches_official_sdk_vector` in src/sms/acs3.rs.

    python3 gen_acs3_vector.py > acs3_vector.txt

The functions below are copied verbatim (stdlib-only parts) from the official
Alibaba Cloud SDK, `alibabacloud_tea_openapi` 0.4.8, `alibabacloud_tea_openapi/utils.py`
(`signature_method`, `get_canonical_query_string`, `get_canonicalized_headers`,
`Utils.get_authorization`, `Utils.hash`, `Utils.hex_encode`). Copying them keeps this
script free of the SDK's third-party dependencies while computing exactly what the
SDK computes. Inputs must stay identical to the Rust test.
"""
import binascii
import hashlib
import hmac
from types import SimpleNamespace
from urllib.parse import quote


def to_str(v):
    return v if isinstance(v, str) else str(v)


def signature_method(secret, source, sign_type):
    source = source.encode('utf-8')
    secret = secret.encode('utf-8')
    if sign_type == 'ACS3-HMAC-SHA256':
        return hmac.new(secret, source, hashlib.sha256).digest()
    raise ValueError(sign_type)


def get_canonical_query_string(query):
    if query is None or len(query) <= 0:
        return ''
    canon_keys = []
    for k, v in query.items():
        if v is not None:
            canon_keys.append(k)

    canon_keys.sort()
    query_string = ''
    for key in canon_keys:
        value = quote(query[key], safe='~', encoding='utf-8')
        if value is None:
            s = f'{key}&'
        else:
            s = f'{key}={value}&'
        query_string += s
    return query_string[:-1]


def get_canonicalized_headers(headers):
    canon_keys = []
    tmp_headers = {}
    for k, v in headers.items():
        if v is not None:
            if k.lower() not in canon_keys:
                canon_keys.append(k.lower())
                tmp_headers[k.lower()] = [to_str(v).strip()]
            else:
                tmp_headers[k.lower()].append(to_str(v).strip())

    canon_keys.sort()
    canonical_headers = ''
    for key in canon_keys:
        header_entry = ','.join(sorted(tmp_headers[key]))
        s = f'{key}:{header_entry}\n'
        canonical_headers += s
    return canonical_headers, ';'.join(canon_keys)


def sdk_hash(raw, sign_type):
    if sign_type == 'ACS3-HMAC-SHA256':
        return hashlib.sha256(raw).digest()
    raise ValueError(sign_type)


def hex_encode(raw):
    if raw:
        return binascii.b2a_hex(raw).decode('utf-8')


def get_authorization(request, sign_type, payload, ak, secret):
    canonical_uri = request.pathname if request.pathname else '/'
    canonicalized_query = get_canonical_query_string(request.query)
    canonicalized_headers, signed_headers = get_canonicalized_headers(request.headers)

    canonical_request = f'{request.method}\n' \
                        f'{canonical_uri}\n' \
                        f'{canonicalized_query}\n' \
                        f'{canonicalized_headers}\n' \
                        f'{signed_headers}\n' \
                        f'{payload}'

    str_to_sign = f'{sign_type}\n{hex_encode(sdk_hash(canonical_request.encode("utf-8"), sign_type))}'
    signature = hex_encode(signature_method(secret, str_to_sign, sign_type))
    auth = f'{sign_type} Credential={ak},SignedHeaders={signed_headers},Signature={signature}'
    return auth


EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
req = SimpleNamespace(
    method="POST",
    pathname="/",
    query={
        "PhoneNumber": "13800000000",
        "CountryCode": "86",
        "SignName": "速通互联验证码",
        "TemplateCode": "100001",
        "TemplateParam": '{"code":"##code##","min":"5"}',
        "CodeLength": "6",
    },
    headers={
        "host": "dypnsapi.aliyuncs.com",
        "x-acs-action": "SendSmsVerifyCode",
        "x-acs-version": "2017-05-25",
        "x-acs-date": "2026-12-01T00:00:00Z",
        "x-acs-signature-nonce": "3156853299f313e23d1673dc12e1703d",
        "x-acs-content-sha256": EMPTY,
    },
)
print(get_authorization(req, "ACS3-HMAC-SHA256", EMPTY, "testAccessKeyId", "testAccessKeySecret"))
