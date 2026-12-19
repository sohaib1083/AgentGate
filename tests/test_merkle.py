import hashlib
import random

from agentgate.merkle import (EMPTY_ROOT, MerkleTree, leaf_hash, node_hash, verify_consistency,
                              verify_inclusion)


def naive_root(leaves):
    """RFC 6962 MTH, written directly from the definition."""
    if not leaves:
        return EMPTY_ROOT
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node_hash(naive_root(leaves[:k]), naive_root(leaves[k:]))


def leaves(n):
    return [leaf_hash(f"entry-{i}".encode()) for i in range(n)]


def test_empty_root_is_hash_of_empty_string():
    assert MerkleTree().root() == hashlib.sha256(b"").digest()


def test_root_matches_definition_for_many_sizes():
    for n in range(1, 70):
        ls = leaves(n)
        t = MerkleTree(ls)
        assert t.root() == naive_root(ls)
        for m in (1, n // 2 or 1, n):
            assert t.root(m) == naive_root(ls[:m])


def test_inclusion_proofs_verify_and_reject_wrong_leaf():
    for n in range(1, 40):
        t = MerkleTree(leaves(n))
        root = t.root()
        for i in range(n):
            p = t.inclusion_proof(i)
            assert verify_inclusion(t.leaves[i], i, n, p, root)
            assert not verify_inclusion(leaf_hash(b"forged"), i, n, p, root)
            if n > 1:
                assert not verify_inclusion(t.leaves[i], (i + 1) % n, n, p, root)


def test_consistency_proofs_verify_for_all_pairs():
    n = 33
    t = MerkleTree(leaves(n))
    for a in range(1, n + 1):
        for b in range(a, n + 1):
            p = t.consistency_proof(a, b)
            assert verify_consistency(a, b, t.root(a), t.root(b), p), (a, b)


def test_consistency_fails_if_history_rewritten():
    ls = leaves(20)
    t1 = MerkleTree(ls)
    old_root = t1.root(9)
    ls2 = list(ls)
    ls2[4] = leaf_hash(b"rewritten")
    t2 = MerkleTree(ls2)
    p = t2.consistency_proof(9, 20)
    assert not verify_consistency(9, 20, old_root, t2.root(20), p)


def test_random_appends_keep_cache_correct():
    rng = random.Random(1)
    t = MerkleTree()
    ref = []
    for _ in range(200):
        lh = leaf_hash(str(rng.random()).encode())
        t.append(lh)
        ref.append(lh)
        if rng.random() < 0.2:
            assert t.root() == naive_root(ref)
