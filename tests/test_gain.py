"""Preamp control of a Neutrik NA2-IO-DPRO (bytes from Gain.pcapng) and the
analog level of an AVIO adapter (bytes as netaudio builds them)."""
import pytest

from legacy2nmos import dante, neutrik

H = bytes.fromhex


def test_neutrik_commands_as_in_the_capture():
    # DPRO Controller -> NA2, in the order they were sent
    assert neutrik.build_set(1, neutrik.GAIN, 0x0B) == H(
        "3b01001b00000001010012000000040001010400010105000000010b")
    assert neutrik.build_set(1, neutrik.GAIN, 0) == H(
        "3b01001b000000010100120000000400010104000101050000000100")
    assert neutrik.build_set(1, neutrik.HIGHPASS, 1) == H(
        "3b01001b000000010100120000000100010101000101040000000101")
    assert neutrik.build_set(2, neutrik.GAIN, 0x12) == H(
        "3b01001b000000010100120000000400020104000201050000000112")
    assert neutrik.build_set(2, neutrik.HIGHPASS, 0) == H(
        "3b01001b000000010100120000000100020101000201040000000100")
    for bad in ((1, 3, 1), (1, 8, 1),            # +48 V / MIC-LINE: which is which is open
                (1, neutrik.GAIN, 68), (1, neutrik.HIGHPASS, 2), (0, neutrik.GAIN, 1)):
        with pytest.raises(ValueError):
            neutrik.build_set(*bad)


def test_neutrik_stream_and_response():
    stream = (H("3b01000b0000000401000200")                                   # keep-alive, 2 s
              + H("3b0100140000000301000b0000000400010100010b")                # gain ch1 = 11
              + H("3b01002a00000002010021000000000001040700000008effe0000020001"
                  "0508000000ff020202c6c8fefe")                                # levels
              + H("3b010014000000030100"))                                     # cut off
    pdus, rest = neutrik.split(stream)
    assert [kind for kind, _ in pdus] == [neutrik.KEEPALIVE, neutrik.RESPONSE,
                                          neutrik.NOTIFICATION]
    assert rest == H("3b010014000000030100")
    assert pdus[0][1] == H("0200")
    assert neutrik.parse_response(pdus[1][1]) == (
        neutrik.object_number(1, neutrik.GAIN), 0, b"\x0b")
    assert neutrik.split(b"")[0] == [] and neutrik.parse_response(b"\x00") is None


def test_avio_level_as_netaudio_builds_it():
    mac = H("525400000000")
    assert dante.build_avio_level("in", 1, 1, mac, 0x0344).hex() == (
        "ffff0034034400005254000000000000417564696e617465072710010a000000"
        "0000010001000c00100100000000000100000001")
    assert dante.build_avio_level("in", 2, 3, mac, 0x0344).hex() == (
        "ffff0034034400005254000000000000417564696e617465072710010a000000"
        "0000010001000c00100100000000000200000003")
    assert dante.build_avio_level("out", 1, 5, mac, 0x0326).hex() == (
        "ffff0034032600005254000000000000417564696e617465072710020a000000"
        "0000010001000c00100200000000000100000005")
    for bad in (("in", 1, 0), ("out", 1, 6), ("tx", 1, 1), ("in", 0, 1)):
        with pytest.raises(ValueError):
            dante.build_avio_level(*bad, mac=mac)
