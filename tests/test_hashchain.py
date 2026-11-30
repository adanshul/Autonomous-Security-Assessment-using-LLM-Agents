from aegis.log.hashchain import HashChainLog


def test_chain_verifies_when_intact():
    log = HashChainLog()
    for i in range(5):
        log.append("execute", {"i": i})
    assert log.verify()


def test_tampered_payload_detected():
    log = HashChainLog()
    for i in range(5):
        log.append("execute", {"i": i})
    log.records[2].payload["i"] = 999  # tamper
    assert not log.verify()


def test_reorder_detected():
    log = HashChainLog()
    for i in range(4):
        log.append("execute", {"i": i})
    log.records[1], log.records[2] = log.records[2], log.records[1]
    assert not log.verify()


def test_deletion_detected():
    log = HashChainLog()
    for i in range(4):
        log.append("execute", {"i": i})
    del log.records[2]
    assert not log.verify()
