"""Historical Piggo SRP primitive regression vectors; no login or network calls."""

import pytest

from app.site_login.piggo_srp import piggo_srp_proof, verify_piggo_srp_m2


def test_srp_matches_independent_synthetic_vector():
    server_public = "326211a102932d5d235cbf5d53f5df33f05b7ba965a3c34533ba1f71c943f85e9e380b89e2b55d1f2d52aa609663e07432137b10eb4aba5794ac5c1f737cc6cc1f609cf64c03458059feed9f20634d604f2e1fca0ba95016777e15df8b7530a105ccd24308c82d1838cf10b5a14209f9c0fd1016017b577e129460cc8808807f9bfb8fd4f86ad8ab1caf532f953e75f4e9c1a4706e1c7720129161f168fe6a9af75df89da9e1a3c18e9ab906885ee3ffdba43a9a1eb65d61a4fa456527fe35fd2b7556114b6231ea72da9079cfd0c7a4be8e660338e1dfe1637ea6c431c42357c39dbd6c5dcb82e35e073ca63fabde07a829899cb7575a697e9ffad993d1148a"
    proof = piggo_srp_proof("fixture", "0102030405060708090a0b0c0d0e0f10", server_public, "synthetic-password", private_bytes=bytes.fromhex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"))
    assert proof.m1_hex == "cec6ac99a9f5e047db01075213b96b440bad4696e3347cb4fe30f4b8a03fbb3c"
    assert proof.expected_m2_hex == "701c77d2f3150031c17e5a40cfa675b900effe1fb559c23b6df573d6bf661d49"
    assert verify_piggo_srp_m2(proof.expected_m2_hex, proof.expected_m2_hex.upper())
    assert not verify_piggo_srp_m2(proof.expected_m2_hex, "wrong")


@pytest.mark.parametrize("salt,public,private", [("bad", "02", b"x" * 32), ("01" * 16, "00", b"x" * 32), ("01" * 16, "02", b"\0" * 32)])
def test_srp_rejects_invalid_public_inputs(salt, public, private):
    with pytest.raises(ValueError): piggo_srp_proof("fixture", salt, public, "password", private_bytes=private)
