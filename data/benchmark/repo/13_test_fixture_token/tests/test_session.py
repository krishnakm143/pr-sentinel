from app.session import decode


def test_decode_rejects_garbage():
    session_token = "dGhpc0lzQUZpeHR1cmVPbmx5MTIz"
    assert decode(session_token) is None
