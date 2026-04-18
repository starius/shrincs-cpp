# Threshold / MPC Research Notes For SHRINCS

## Reader Introduction

This section is meant to make the rest of the document readable to someone who is new to hash-based signatures, or who knows the general area but does not already have the SHRINCS design in their head.

The progression is:

1. ordinary one-time hash-based signatures;
2. Winternitz chains;
3. compressed WOTS with grinding;
4. Merkle trees, XMSS, and hypertrees;
5. FORS and the stateless layer;
6. the exact primitives SHRINCS uses;
7. the threshold / MPC terms used later in the document.

The goal here is not formal proof completeness. The goal is to build the right mental model.

### 1. Why Hash-Based Signatures Look So Different From Schnorr

Schnorr signatures are algebraic.

That has two major consequences:

- their syntax is compact;
- they admit elegant threshold constructions such as MuSig2 and FROST because the signing equations are linear enough to split across parties.

Hash-based signatures are almost the opposite:

- security comes from one-wayness, preimage resistance, and related properties of hash functions;
- there is little or no useful algebraic structure;
- signatures are built from many individual hash evaluations arranged into chains and trees.

This makes them attractive for post-quantum security, but awkward for threshold signing.

The rest of this introduction explains those chains and trees.

### 2. Lamport Signatures: The First Mental Model

The simplest hash-based signature is Lamport OTS.

Very roughly:

- to sign a 256-bit message digest, the signer prepares many secret random values;
- the public key is just the hashes of those values;
- to sign a bit `0` or `1`, the signer reveals the corresponding secret value;
- the verifier hashes the revealed values and checks that they match the public key.

The idea is simple:

- verification is easy because hashing forward is easy;
- forgery is hard because it would require finding a hidden preimage that was never revealed.

Lamport signatures are conceptually important because they show the core pattern:

- keep secret **preimages**;
- publish their hashed images;
- reveal carefully chosen preimages to sign.

But Lamport signatures are huge. That is why Winternitz signatures were invented.

### 3. Winternitz Signatures: From Many Independent Secrets To Hash Chains

Instead of having a completely separate secret for every single message bit choice, WOTS uses **hash chains**.

A hash chain is:

- start from a secret value `x`;
- hash it once to get `H(x)`;
- hash again to get `H(H(x))`;
- keep going until you reach the final chain endpoint.

If the chain length is `w`, then each chain can represent a digit in base `w`.

The basic rule is:

- the signer reveals a chain value at position `a`;
- the verifier hashes it forward the remaining `w - 1 - a` times to recover the endpoint.

So one chain signs one base-`w` digit.

A whole message digest is first encoded into many base-`w` digits:

- if `w = 256`, a byte is already one digit;
- if `w = 4`, each byte becomes four 2-bit digits;
- larger `w` means fewer chains but longer chains;
- smaller `w` means more chains but shorter chains.

This tradeoff shows up everywhere later in the document.

Useful terminology:

- **chain start**: the secret initial preimage of a chain;
- **chain position**: how many hash steps have been applied;
- **chain endpoint**: the final public value after `w - 1` steps;
- **digit**: the message-dependent position chosen on a chain.

ASCII picture:

```text
chain start                                  public endpoint
   x0  --H-->  x1  --H-->  x2  --H--> ... --H-->  x_(w-1)
                 ^                                         ^
                 |                                         |
          signer reveals                             verifier hashes
          one position x_a                           forward until here
          for digit a
```

### 4. Why WOTS Needs A Checksum

There is a subtle problem with naive Winternitz signatures.

If an attacker sees a signature value at chain position `a`, the attacker can always hash it **forward** to positions `a + 1`, `a + 2`, and so on.

So if a valid signature on one message corresponds to digit vector:

- `a = (a_0, ..., a_{l-1})`,

then an attacker can derive valid chain values for any larger vector:

- `b = (b_0, ..., b_{l-1})` with `b_i >= a_i` for all `i`.

To stop this, classic WOTS adds a **checksum**:

- the checksum depends on how much "unused room" is left in the message digits;
- so if you try to increase some message digits, some checksum digits must decrease;
- that forces the attacker to go **backwards** on at least one chain;
- going backwards means inverting the hash, which should be hard.

This is the core security intuition of Winternitz signatures:

- forward extension is easy;
- but the encoding plus checksum ensures a forgery needs at least one backward step.

That intuition is very important later when we analyze bad threshold ideas.

ASCII picture:

```text
seen signature positions:

  chain 0: a0
  chain 1: a1
  ...
  chain l: al

attacker can always move FORWARD:

  a_i -> a_i+1 -> a_i+2 -> ...

checksum / constrained encoding tries to force:

  "if some coordinates go up, at least one coordinate must go down"

and "go down" means:

  attacker would need an unseen preimage
```

### 5. WOTS+, WOTS-TW, And Tweakable Hashing

In modern schemes, the raw hash function is not used identically everywhere.

Instead, one uses a **tweakable hash**:

- same underlying hash function;
- but each call is tagged with context such as:
  - which tree;
  - which leaf;
  - which chain;
  - which hash step;
  - which purpose.

In Bitcoin language this is close to "tagged hashing".

In SPHINCS-like language it is often written as:

- `Th(P, T, m)`,

where:

- `P` is a public parameter or public seed;
- `T` is a tweak / address / domain separator;
- `m` is the input being hashed.

This matters because otherwise two different places in the scheme could accidentally reuse the same hash domain.

In SHRINCS the tweak is represented by the address structure `ADRS`.

In this document you will see both:

- `Th(...)` in generic literature-style explanations;
- `Tw(...)` in the SHRINCS-specific formulas.

They mean the same kind of object here: a tweakable hash call. The notation changes, but the idea does not.

What matters operationally is where `Tw` gets used. In SHRINCS it is the "hash with context" that appears in many places:

- each step of a WOTS chain;
- compression of all WOTS chain endpoints into one WOTS public key;
- hashing children into Merkle-tree internal nodes;
- compression of FORS roots;
- final combination of the stateful and stateless roots into `PK.root`.

So a good way to think about `Tw` is:

- it is not one special subroutine used in one corner of the scheme;
- it is the main contextual hash operator that glues the whole construction together.

ASCII picture:

```text
same SHA-256 core, different tweaks / addresses:

  Tw(PK.seed, ADRS_for_chain_step,   x)  -> advance one WOTS chain step
  Tw(PK.seed, ADRS_for_wots_pk,      ...) -> compress WOTS endpoints
  Tw(PK.seed, ADRS_for_tree_node,    L||R) -> hash Merkle children
  Tw(PK.seed, ADRS_for_root,         PK.sf || PK.sl) -> final public root

the tweak says "what role is this hash call playing?"
```

### 6. PRFs And Seed-Based Key Generation

A real hash-based scheme does not want to store every chain start explicitly.

Instead, it stores a small seed and derives per-chain secrets pseudorandomly.

So instead of:

- storing every chain start `x_j`,

the signer stores:

- `SK.seed`,

and computes each chain start as something like:

- `PRF(SK.seed, chain_identifier)`.

This is why modern hash-based signatures are built from:

- a hash function;
- a tweakable hash;
- one or more pseudorandom functions.

In SHRINCS, there are two different secret seeds with different jobs:

- `SK.seed`: used to derive chain starts and FORS leaf secrets;
- `SK.prf`: used to derive the randomizer `R` used in message hashing.

That distinction becomes very important for threshold signing.

At this point it is worth explaining what the randomizer `R` actually is.

`R` is a per-signature value mixed into the message hash before the message is encoded into WOTS or FORS positions.

So instead of thinking:

- "the scheme signs `H(m)`",

it is better to think:

- "the scheme signs a randomized digest derived from `(R, m, PK.seed, PK.root, ...)`".

Why do this?

- it reduces the scheme's reliance on raw collision-style reasoning about the message hash;
- it makes the signed digest depend on a fresh per-signature value;
- it gives the signer a handle for grinding in constructions such as WOTS+C and FORS+C.

In particular, `R` is not just decoration.

It changes which digest is signed.

That means two signatures on the same human-readable message can, in general, legitimately produce different internal digests because they used different `R` values.

Another good mental model is:

- `R` plays a role somewhat analogous to a nonce or salt in the hashing stage;
- but unlike a Schnorr nonce, it is not part of an algebraic response equation;
- it is simply part of the data fed into the hash that defines what is being signed.

In SHRINCS, the verifier usually sees `R` inside the signature, recomputes the same randomized digest, and then verifies from there.

ASCII picture:

```text
without randomization:

  message m  ------> digest

with randomization:

  message m
      ^
      |
      R   (chosen / derived fresh for this signature)
      |
      +-------> randomized digest

same message, different R  => potentially different internal digest
```

### 7. What SHRINCS Actually Uses As Hashes And PRFs

Current SHRINCS is conservative in this sense:

- the internal hash is SHA-256, truncated to `n` bytes;
- the tweakable hash is built from SHA-256 plus `PK.seed` and `ADRS`;
- the secret randomizer generation uses HMAC-SHA-256.

More concretely:

- `Tw(PK.seed, ADRS, m) = SHA-256(PK.seed* || ADRS || m)[0:n]`
- `PRF(PK.seed, ADRS, SK.seed) = Tw(PK.seed, ADRS, SK.seed)`
- `PRF_msg(SK.prf, PK.seed, opt_rand, m) = HMAC-SHA-256(...)`

where `PK.seed*` means the spec's SHA-256 block-precomputation trick using `PK.seed`.

The important practical message is:

- current SHRINCS is **SHA-256 / HMAC-SHA-256 based**;
- it is not designed around arithmetic-circuit-friendly primitives such as Poseidon2.

That is why thresholdizing it is much harder than thresholdizing an AO-hash-based construction.

### 8. WOTS+C: Compressed Winternitz With Constant-Sum Encoding

Classic WOTS carries explicit checksum material in the signature.

WOTS+C removes that explicit checksum and replaces it with a **grinding condition**.

The idea is:

- instead of signing an arbitrary message digest;
- keep changing the digest input until the resulting digit vector already has the desired total sum.

So rather than saying:

- "here is the message encoding plus its checksum",

WOTS+C says:

- "I searched until the message encoding landed in the subset of valid constant-sum encodings."

That lets the verifier:

- reconstruct the digits;
- check the fixed target sum `S_wn`;
- avoid receiving checksum digits explicitly.

This is a compression trick.

#### The main parameters in WOTS+C

- `w`: Winternitz base / chain length parameter
- `l`: number of chains
- `S_wn`: target sum of the base-`w` digits
- `R`: per-signature randomizer
- `ctr`: grinding counter

For a candidate digest:

- convert it to base-`w`;
- obtain digits `d_0, ..., d_{l-1}`;
- accept only if:
  - `sum_i d_i = S_wn`.

If not, keep searching.

#### Why `S_wn` matters

If `S_wn` is close to the average digit sum:

- signing / grinding is easier;
- verification is more expensive.

If `S_wn` is pushed upward:

- grinding becomes harder;
- verification becomes cheaper because fewer forward hashes remain.

This is one of the central parameter tradeoffs in SHRINCS.

ASCII picture:

```text
candidate digest
    |
    v
base-w digits: d0, d1, ..., d_(l-1)
    |
    +--> accept only if d0 + d1 + ... + d_(l-1) = S_wn
    |
    `--> otherwise keep grinding
```

### 9. Grinding

Grinding means:

- repeatedly trying different randomness or counters;
- until a hash output satisfies some special condition.

In this document, grinding appears in two places:

- WOTS+C;
- FORS+C.

Grinding is not merely a performance nuisance. It changes the threshold story because one must ask:

- is the search using only public data?
- or is each search step using a secret-key PRF?

That distinction decides whether threshold signing is plausible or hopeless.

### 10. WOTS+C In SHRINCS: Two-Phase Hashing

SHRINCS uses a particularly important WOTS+C structure.

The two hash names in this subsection have different jobs:

- `H_msg(...)` is the hash that binds the actual message being signed.
  It mixes the message `m` with the randomizer `R` and public context such as
  `PK.seed`, `PK.root`, and `ADRS`, and outputs the first randomized digest.
- `H_grind(...)` is the public "try another candidate" hash used only for the
  WOTS+C constant-sum search. It takes that first digest, adds a public counter
  `ctr`, and produces a candidate value that will later be interpreted as
  base-`w` digits.

So the mental model is:

- `H_msg` answers: "what message-dependent digest are we trying to sign?"
- `H_grind` answers: "for this digest, which public counter value gives a
  valid WOTS+C encoding?"

For ordinary user messages, stateful WOTS+C signing goes in two phases:

1. Compute the first randomized, message-binding digest:
   - `digest = H_msg(ADRS, R, PK.seed, PK.root, m)`
2. Run a public countered search on that digest:
   - `grind_out = H_grind(ADRS, PK.seed, digest, ctr)`
   - convert `grind_out` to base-`w`
   - accept if the target-sum condition holds

In other words:

- `H_msg` is about the message;
- `H_grind` is about finding a valid WOTS+C representation of that message
  digest.

It is also important not to confuse `R` with `ctr`.

- `R` is the per-signature randomizer.
  It is chosen first, before `H_msg` is evaluated.
  In the stateful WOTS+C path it comes from `PRF_msg(SK.prf, ...)`.
- `ctr` is the grinding counter.
  It is chosen second, only after the first digest is already known.
  The signer increments `ctr = 0, 1, 2, ...` until `H_grind(...)` lands in a
  valid constant-sum encoding.

So the order is:

1. choose / derive `R`;
2. compute `digest = H_msg(...)`;
3. search for a valid `ctr` using `H_grind(...)`;
4. sign the resulting base-`w` positions.

For the stateful WOTS+C signature format, both values are carried in the
signature because the verifier needs both of them:

- `R` so it can recompute the first randomized digest;
- `ctr` so it can recompute the public grinding result and recover the same
  base-`w` digits.

This is a crucial design fact.

Once `R` is known:

- `digest` is public;
- the `ctr` search is public;
- the resulting WOTS chain positions are public.

This is exactly why the stateful SHRINCS path looks much more threshold-friendly than the stateless one.

ASCII picture:

```text
stateful WOTS+C in SHRINCS

message --> PRF_msg --> R --> H_msg --> digest --> H_grind(digest, ctr)
                                                 --> base-w digits
                                                 --> sum == S_wn ?

only the PRF_msg step is secret-key work
```

### 11. Internal Signatures Versus External Signatures

Not every WOTS signature in a tree-based scheme signs a user transaction message.

Some signatures sign:

- a Merkle tree root;
- a FORS public key;
- or another already-hashed internal object.

This matters because:

- when the message is already a fixed internal hash, there is no need to hash the user message again in the same way;
- in SHRINCS, internal XMSS signatures can skip the first message-hash phase and work directly from the internal root value.

Later in the note, when "internal signature" appears, it refers to this kind of tree-internal signing step.

### 12. Merkle Trees: Turning One-Time Signatures Into Many-Time Signatures

A one-time signature can only be used once.

To sign many times, one places many one-time public keys as leaves in a Merkle tree:

- each leaf is a one-time public key or a hash/compression of it;
- each internal node is the hash of its two children;
- the root becomes the global public key.

To sign:

- choose one unused leaf;
- produce the one-time signature for that leaf;
- include the authentication path from the leaf to the root.

To verify:

- reconstruct the one-time public key from the signature;
- hash upward using the authentication path;
- check that the result equals the public root.

Useful terms:

- **leaf**: one one-time public key
- **authentication path**: siblings needed to recompute the root
- **root**: the overall public key
- **state**: the signer must know which leaves are already used

ASCII picture:

```text
                   root = public key
                      /            \
                   node            node
                  /   \           /   \
               leaf  leaf      leaf  leaf
                |      |         |      |
              WOTS   WOTS      WOTS   WOTS

signature = one leaf's WOTS signature + sibling nodes on path to root
```

### 13. XMSS: The Standard Stateful Merkle-Signature Pattern

XMSS is the canonical stateful tree-based hash signature.

It combines:

- WOTS at the leaves;
- a Merkle tree above them.

It is stateful because:

- each WOTS leaf must be used at most once;
- reusing a leaf can break security.

So XMSS gives compact signatures, but at the cost of persistent state management.

That tradeoff is central:

- stateful schemes are operationally awkward;
- but they are much friendlier to threshold precomputation than stateless SPHINCS-like schemes.

### 14. Hypertrees: XMSS_MT And SPHINCS-Style Scaling

One Merkle tree can support only as many signatures as it has leaves.

To scale further, schemes use a **hypertree**:

- a tree of trees;
- lower-level roots are signed by higher-level leaves;
- this lets the system support a much larger total number of signatures without one enormous monolithic tree.

XMSS_MT is stateful hypertree XMSS.

SPHINCS+ uses a hypertree too, but combines it with a few-time signature at the bottom so that leaf reuse becomes statistically acceptable rather than strictly forbidden.

### 15. FORS: A Few-Time Signature

FORS is not one-time and not many-time.

It is a **few-time signature**.

ASCII picture:

```text
one FORS instance = k small Merkle trees

tree 0               tree 1               ...               tree k-1

    root_0              root_1                                root_{k-1}
    /   \               /   \                                  /    \
  ...   ...           ...   ...                              ...    ...
  /       \           /       \                              /        \
sk_0,0  sk_0,j0    sk_1,0  sk_1,j1                         sk_k-1,0 sk_k-1,j{k-1}

message digest  --->  j0, j1, ..., j{k-1}

signature reveals:
  one secret leaf in each tree
  + its authentication path up to that tree's root

public key:
  FORS_pk = H(root_0 || root_1 || ... || root_{k-1})
```

The idea is:

- instead of one WOTS chain block, use several small trees;
- hash the message to choose one leaf in each small tree;
- reveal those leaf secrets and their auth paths;
- compress the roots into one FORS public key.

Suppose one fixed FORS instance has:

- `k` trees;
- tree height `a`;
- therefore `2^a` possible revealed leaves per tree;
- and total digest/index space size `2^(k*a)`.

If the same FORS instance is reused `r` times, then each signature reveals one leaf
per tree. After `r` uses:

- in each tree, at most `r` leaf indices have been exposed;
- so the number of digest tuples that can be signed using only already exposed
  leaves is at most `r^k`.

That gives the simple combinatorial upper bound:

```text
signable_digest_fraction <= r^k / 2^(k*a) = (r / 2^a)^k
```

There is also a cleaner probabilistic view.

For one tree, the probability that a fresh target index has already been exposed
after `r` signatures is:

```text
p1(r) = 1 - (1 - 2^(-a))^r
```

Assuming the `k` tree indices behave independently, the probability that a fresh
target digest is fully covered by already exposed leaves is:

```text
p_FORS(r) = [1 - (1 - 2^(-a))^r]^k
```

For the practically relevant regime `r << 2^a`, this simplifies to:

```text
p_FORS(r) ~= (r / 2^a)^k = 2^(-(k*a - k*log2(r)))
```

So the shape is:

- not exponential in the number of reuses `r`;
- polynomial in `r`, of degree `k`;
- equivalently, the effective security drops by about `k * log2(r)` bits.

This last form is often the easiest mental model:

- every doubling of reuse costs about `k` bits of security;
- the larger `k` is, the more sharply reuse hurts;
- once `r` becomes comparable to `2^a`, the small-`r` approximation stops being
  accurate and the curve bends toward saturation.

For SHRINCS' current FORS parameters `k = 6`, `a = 22`, the small-`r`
approximation gives:

| Reuses of one FORS instance `r` | Approx. covered digest fraction | Approx. effective security |
| --- | --- | --- |
| `1` | `2^-132` | `132` bits |
| `2` | `2^-126` | `126` bits |
| `4` | `2^-120` | `120` bits |
| `8` | `2^-114` | `114` bits |
| `16` | `2^-108` | `108` bits |
| `32` | `2^-102` | `102` bits |
| `64` | `2^-96` | `96` bits |
| `256` | `2^-84` | `84` bits |
| `1024` | `2^-72` | `72` bits |

So FORS security degrades gradually with repeated use because:

- each signature reveals more secret leaves;
- after enough signatures on the same FORS instance, the adversary accumulates too much information.

This is only the trivial "already exposed leaves" attack on one reused FORS
instance, not the full security analysis of a whole SPHINCS-like system. But it is
the right first-order picture for why FORS is called few-time rather than one-time
or many-time.

So FORS is safe only if:

- the same FORS instance is not reused too often.

### 16. Why SPHINCS Uses FORS

FORS is what makes a stateless SPHINCS-like design possible.

If the bottom leaf used a strict one-time signature directly, then:

- reusing the same bottom leaf would be catastrophic;
- a stateless signer selecting leaves pseudorandomly would eventually collide;
- collisions would force a much larger tree if one wanted negligible probability of reuse.

FORS relaxes this:

- some leaf reuse is tolerated;
- the hypertree only has to ensure that the same FORS instance is not reused too often.

This is why removing FORS is not a local tweak. It changes the whole stateless design story.

ASCII picture:

```text
without FORS:

  message --> one-time leaf directly

stateless problem:

  same leaf chosen twice => catastrophic reuse

with FORS:

  message --> few-time layer --> hypertree leaf

now some reuse is tolerable, provided one FORS instance is not overused too often
```

### 17. FORS+C In SHRINCS

SHRINCS uses FORS+C, which is a compressed variant of FORS.

The idea is similar in spirit to WOTS+C:

- grind until one designated FORS tree is forced into a fixed trivial opening;
- then omit that tree's contribution from the signature.

In the SHRINCS spec:

- the last FORS index is forced to zero;
- the signer omits the corresponding secret leaf and authentication path;
- the signature becomes shorter.

But there is a critical implementation detail:

- in current SHRINCS, stateless grinding is done by iterating `PRF_msg_ctr(SK.prf, ..., ctr, m)` to produce new `R` values;
  - here `PRF_msg_ctr` is the counter-augmented version of `PRF_msg`: the signer mixes a trial counter `ctr` into the secret HMAC-based randomizer derivation so that each retry gets a fresh candidate `R`;
- then `H_msg_fors(...)` is evaluated on that `R`;
  - here `H_msg_fors` is the FORS-specific message hash: it turns `(R, m, PK.seed, PK.root, ADRS)` into the unified stateless digest from which both the FORS leaf indices and the hypertree-routing bits are extracted.

So unlike stateful WOTS+C:

- the FORS+C grinding loop is not public;
- every trial consumes a secret-key PRF evaluation.
- the verifier sees only the final `R`, not the internal search counter `ctr`.

That is the main reason the stateless threshold path is hard.

ASCII picture:

```text
stateless FORS+C in current SHRINCS

message --> PRF_msg_ctr(sk.prf, ctr, m) --> R --> H_msg_fors(R, m)
                                                 --> FORS indices
                                                 --> condition satisfied?

every retry needs another SECRET PRF evaluation
```

### 18. The Trees Inside SHRINCS: UXMSS And XMSS

SHRINCS is hybrid. It has two different tree systems.

#### Stateful side: UXMSS

The stateful side uses an **unbalanced XMSS** tree, called UXMSS.

The tree is intentionally skewed so that:

- the first few signatures are very small;
- signature size grows roughly with the signature counter `q` (the stateful leaf index / "which one-time key are we consuming next?" counter).

This is tailored to the "most wallets sign rarely" intuition.

So:

- early stateful signatures are very compact;
- the signer must track the current `q`;
- if state is lost, this path cannot be safely continued.

ASCII picture:

```text
UXMSS intuition

root
 |
+-- left:  WOTS for q = 1
|
`-- right subtree
     |
     +-- left:  WOTS for q = 2
     |
     `-- deeper right subtree
           ...

small q  => short auth path
large q  => longer auth path
```

#### Stateless side: balanced XMSS hypertree

The stateless side uses:

- a FORS+C layer at the bottom;
- then a balanced `d`-layer XMSS hypertree above it.

This gives:

- no state requirement for the signer;
- but larger signatures and more hashing.

### 19. The SHRINCS Key Material

SHRINCS key generation conceptually creates:

- `SK.seed`: seed for deriving secret chain/leaf values;
- `SK.prf`: seed for deriving per-signature randomness `R`;
- `PK.seed`: public seed used in tweakable hashing and derivations;
- `PK.sf`: root of the stateful UXMSS side;
- `PK.sl`: root of the stateless hypertree side;
- `PK.root`: one final root combining both sides.

So one SHRINCS public key commits to:

- the stateful tree;
- the stateless tree;
- and the possibility of using either path.

This is the defining idea of SHRINCS.

### 20. Stateful And Stateless Signing In SHRINCS

There are two signing modes.

#### Stateful mode

- use the next unused UXMSS leaf `q`;
- create a WOTS+C signature on the user message;
- include the UXMSS authentication path;
- prepend `PK.sl` so the verifier can recompute the global root.

This is the compact normal mode.

#### Stateless mode

- use FORS+C to sign the user message digest;
- use the XMSS hypertree to authenticate upward;
- prepend `PK.sf` so the verifier can recompute the global root.

This is the fallback mode.

The idea is:

- as long as state exists, signatures stay small;
- if state is lost, funds remain spendable with larger stateless signatures.

ASCII picture:

```text
                 SHRINCS public key
                       |
          +------------+------------+
          |                         |
       PK.sf                     PK.sl
    stateful root            stateless root
          |                         |
       UXMSS                FORS+C -> XMSS -> XMSS

normal mode:
  state available -> use UXMSS path

recovery mode:
  state lost      -> use FORS + hypertree path
```

More detailed stateless signing flow:

Here:

- `tree_idx` means which XMSS tree inside a hypertree layer is being used;
- `leaf_idx` means which WOTS leaf inside that XMSS tree is being used.

Those indices are parsed out of the unified stateless digest together with the FORS indices.

```text
user message m
     |
     v
PRF_msg_ctr / randomness search
     |
     v
R
     |
     v
H_msg_fors(R, m)
     |
     +--> FORS indices
     +--> hypertree indices (tree_idx, leaf_idx)
     |
     v
FORS+C signature
     |
     v
FORS public key
     |
     v
XMSS layer 0 signature + auth path
     |
     v
layer-0 root
     |
     v
XMSS layer 1 signature + auth path
     |
     v
PK.sl
```

### 21. What The Address Structure `ADRS` Really Does

In SHRINCS, almost every hash call carries an address.

`ADRS` includes fields such as:

- layer;
- tree address;
- type;
- keypair index;
- chain index;
- hash step;
- tree height;
- tree index.

So when later sections mention:

- "same chain but different address",
- "keypair index",
- "tree height",
- "domain separation",

they are all referring to how `ADRS` tells the hash function exactly where in the global structure the call lives.

This is not just implementation detail. It is part of the security boundary.

### 22. The Parameters You Keep Seeing

The most important SHRINCS parameters appearing later are:

- `n`: hash output length in bytes
- `w`: Winternitz base
- `l`: number of WOTS chains
- `S_wn`: WOTS+C target sum
- `hsf`: height / size parameter of the stateful UXMSS side
- `hsl`: total height of the stateless hypertree
- `d`: number of XMSS layers in the stateless hypertree
- `h'`: per-layer XMSS height, typically `hsl / d`
- `a`: FORS tree height
- `k`: number of FORS trees
- `R_SIZE`: size of the randomizer `R`

Intuition:

- `w`, `l`, and `S_wn` control WOTS behavior;
- `a` and `k` control FORS behavior;
- `hsf`, `hsl`, and `d` control how many signatures the stateful and stateless paths support and how large those proofs are.

#### `SHRINCS-B` versus `SHRINCS-L`

SHRINCS has two named **parameter sets**:

- `SHRINCS-B`: **Bitcoin-optimized**
- `SHRINCS-L`: **Liquid-optimized**

The point of this naming is:

- `SHRINCS-B` prioritizes **smaller signatures**, at the cost of more
  verification hashing;
- `SHRINCS-L` prioritizes **lower verification cost**, at the cost of larger
  signatures.

This is a separate axis from **stateful** versus **stateless** signing.

- `stateful` versus `stateless` tells you **which signing mode** is being used;
- `B` versus `L` tells you **which parameter preset** the whole scheme is using.

So both parameter sets contain both signing modes:

- stateful `SHRINCS-B`
- stateless `SHRINCS-B`
- stateful `SHRINCS-L`
- stateless `SHRINCS-L`

In the current code, the main differences between `B` and `L` are the WOTS/stateful
parameters:

- `SHRINCS-B`: `w = 256`, `l = 16`, `S_wn = 2040`, `hsf = 158`
- `SHRINCS-L`: `w = 4`, `l = 64`, `S_wn = 140`, `hsf = 206`

while the stateless hypertree / FORS parameters are the same in this repository:

- `n = 16`, `hsl = 24`, `d = 2`, `a = 22`, `k = 6`

### 23. Threshold / MPC Terms Used Later

The rest of the note discusses threshold signing and MPC, so here is the vocabulary.

#### Secret sharing

A secret can be split into shares:

- no single participant sees the whole secret;
- enough participants together can reconstruct or jointly use it.

Examples:

- XOR sharing for `n-of-n`;
- Shamir sharing for `t-of-n`.

#### Threshold signing

A threshold signature scheme lets:

- any authorized subset of participants;
- jointly produce one valid signature under one public key;
- without reconstructing the whole secret key in one place.

#### MPC

MPC means:

- the parties jointly evaluate a function on secret inputs;
- while revealing only what the protocol is supposed to reveal.

For this document, the function is usually:

- key generation;
- PRF evaluation;
- hash-chain evaluation;
- or full signing.

#### Offline / online split

Many MPC systems split work into:

- an **offline** phase:
  - preprocessing independent of the message;
- an **online** phase:
  - the message-dependent signing interaction.

This split matters enormously for hash-based signatures because:

- a lot of chain work can be precomputed;
- some grinding or message hashing cannot.

#### Malicious security

Malicious security means:

- participants may deviate arbitrarily from the protocol;
- the protocol should still preserve its security goals.

This is stronger than semi-honest security.

#### Honest majority vs dishonest majority

- **honest majority** means more than half, or at least a protocol-specific fraction, are honest;
- **dishonest majority** means security should still hold even if a majority colludes.

Dishonest-majority MPC is typically more expensive.

#### Abort

Many malicious-secure MPC protocols are secure **with abort**:

- a malicious party cannot forge or learn the secret;
- but it may still stop the signing session from completing.

That is often acceptable for a first threshold design.

#### Dealer and CRV

Some threshold hash-based proposals assume:

- a trusted dealer creates the secrets and splits them;
- a public correction structure or common reference value (`CRV`) helps reconstruct correct signatures from the shares.

This can avoid general MPC, but introduces setup trust and often large storage.

### 24. The Main Threshold Lesson To Keep In Mind

When you thresholdize a Schnorr-like signature, the hard part is usually:

- handling algebra carefully.

When you thresholdize a hash-based signature, the hard part is usually:

- deciding which computations remain secret;
- deciding which parts can be precomputed;
- making sure each participant is authorizing one exact message rather than a family of possible messages;
- managing state so that one-time material is never reused.

That is why this document spends so much time on:

- WOTS chain structure;
- grinding;
- FORS;
- stateful versus stateless modes;
- and the exact location of the PRF calls.

ASCII picture:

```text
thresholdization checklist

  which values are secret?       -> seeds, chain starts, PRF outputs
  which work is public?          -> some hashing, some grinding, auth paths
  what can be precomputed?       -> chain intermediates, tree data
  what must bind the message?    -> participant authorization
  what must never be reused?     -> one-time material, state counters
```

### 25. A Reading Hint For The Rest Of This Document

The easiest way to read the rest of the document is:

- think of WOTS as a vector of hash chains;
- think of XMSS as a Merkle tree authenticating many WOTS keys;
- think of FORS as the extra gadget that makes stateless SPHINCS-like signing possible;
- think of SHRINCS as "stateful UXMSS for normal use, stateless FORS+XMSS for recovery";
- and think of threshold research as asking:
  - which of these parts can be shared,
  - which must be computed jointly,
  - and which design choices make that feasible.

## Executive Summary

My current view is:

- A true MuSig2/FROST analogue for current SHRINCS is unlikely.
  - MuSig2/FROST exploit algebraic linearity. Current SHRINCS does not have that structure.
  - The realistic hash-based analogues are either:
    - threshold signing for one shared public key via MPC/secret sharing, or
    - proof/aggregation based constructions that are much less compact and much less MuSig-like.
- A threshold signer for the **stateful SHRINCS path** looks feasible and is the best near-term target.
  - The key observation is that for stateful WOTS+C, the expensive `H_grind` loop is public once `R` is known.
  - Online secret computation can therefore be reduced to a threshold computation of `PRF_msg(SK.prf, ...)`, plus release/reconstruction of precomputed secret-shared chain values.
- A threshold signer for the **stateless SHRINCS fallback** is the main blocker.
  - FORS+C grinding requires repeated evaluations of `PRF_msg_ctr(SK.prf, ..., ctr, m)`.
  - With `a = 22`, this is about `2^22` secret PRF evaluations on average. That is the hardest part of the whole design.
- If the requirement "`public key` and `signature` on consumer hardware within 1 minute" is strict, then the current SHRINCS-B / SHRINCS-L parameter sets are a poor fit for a full dealerless threshold design.
  - The setup / public-key computation cost is dominated by secret evaluation of many SHA-256 based WOTS chains.
  - A threshold **stateful-only** design is realistic.
  - A threshold **full SHRINCS including stateless fallback** likely needs either:
    - relaxed setup latency,
    - a new parameter set, or
    - a new MPC-oriented hash/signature variant.

## Inputs Reviewed

- Paper: [`2203.pdf`](https://github.com/BlockstreamResearch/shrincs-cpp/blob/a5baf3d30352755057e6a30f2bd2bc13adc43070/2203.pdf)
  - "Hash-based Signature Schemes for Bitcoin", Revision `2025-12-05`
- Paper: [`2290.pdf`](https://github.com/BlockstreamResearch/shrincs-cpp/blob/a5baf3d30352755057e6a30f2bd2bc13adc43070/2290.pdf)
  - "Towards Practical Multi-Party Hash Chains using Arithmetization-Oriented Primitives"
- Spec:
  - [`main.tex`](https://github.com/BlockstreamResearch/shrincs-simplicity-verifier/blob/03907616cd55eda3a470449395d416933e481d5b/docs/shrincs_spec/main.tex)
  - [`content/5-functions-and-addresses.tex`](https://github.com/BlockstreamResearch/shrincs-simplicity-verifier/blob/03907616cd55eda3a470449395d416933e481d5b/docs/shrincs_spec/content/5-functions-and-addresses.tex)
  - [`content/6-wots+c.tex`](https://github.com/BlockstreamResearch/shrincs-simplicity-verifier/blob/03907616cd55eda3a470449395d416933e481d5b/docs/shrincs_spec/content/6-wots%2Bc.tex)
  - [`content/8-uxmss.tex`](https://github.com/BlockstreamResearch/shrincs-simplicity-verifier/blob/03907616cd55eda3a470449395d416933e481d5b/docs/shrincs_spec/content/8-uxmss.tex)
  - [`content/9-fors.tex`](https://github.com/BlockstreamResearch/shrincs-simplicity-verifier/blob/03907616cd55eda3a470449395d416933e481d5b/docs/shrincs_spec/content/9-fors.tex)
  - [`content/10-shrincs.tex`](https://github.com/BlockstreamResearch/shrincs-simplicity-verifier/blob/03907616cd55eda3a470449395d416933e481d5b/docs/shrincs_spec/content/10-shrincs.tex)
- MPC landscape list:
  - [`awesome-mpc/readme.md`](https://github.com/rdragos/awesome-mpc/blob/18b3f86ef3b1f869289ec464446f40c79ae0e64f/readme.md)
- Additional web references:
  - Distributed and Threshold Hash-Based Signatures: https://eprint.iacr.org/2022/241.pdf
  - Hash-Based Multi-Signatures for Post-Quantum Ethereum: https://eprint.iacr.org/2025/055.pdf
  - Threshold and Multi-Signature Schemes from Linear Hash Functions: https://link.springer.com/book/10.1007/978-3-031-30589-4?page=2
  - Round-Optimal Oblivious Transfer and MPC from Computational CSIDH: https://eprint.iacr.org/2022/1511
  - A Simple Post-Quantum Oblivious Transfer: https://eprint.iacr.org/2024/1116.pdf

Environment note:

- I attempted to build the local benchmark harness, but this environment is missing OpenSSL development headers.
- Therefore the performance conclusions below come from the spec, the cited papers, and direct cost calculations, not from fresh native timings on this machine.

## Facts That Drive The Design

### 1. Current SHRINCS is SHA-256 / HMAC-SHA-256 based

From the spec:

- `Tw`, `PRF`, `H_msg`, `H_grind`, and `H_msg_fors` are SHA-256 based.
- `PRF_msg` and `PRF_msg_ctr` are HMAC-SHA-256 based.

This matters because:

- current SHRINCS is not naturally aligned with arithmetic secret-sharing MPC;
- the favorable MPC results in `2290.pdf` are for AO hashes such as Poseidon2, not for SHA-256;
  - here "AO hash" means **arithmetization-oriented hash**, i.e. a hash designed to be cheap inside arithmetic circuits and secret-sharing MPC;
- for current SHRINCS, boolean / mixed / garbled-circuit style MPC is the more natural backend.

### 2. The stateful path is much more threshold-friendly than the stateless path

This is the most important technical point.

For **stateful WOTS+C signing**:

1. `R = PRF_msg(SK.prf, PK.seed, opt_rand, m)` is secret-key computation.
2. `digest = H_msg(ADRS, R, PK.seed, PK.root, m)` is public once `R` is known.
3. `ctr` search in `H_grind(...)` is public once `digest` is known.
4. The selected WOTS chain positions are public once `ctr` is known.
5. The authentication path depends only on `q` and the public tree.

Implication:

- online secret work can be reduced to one threshold HMAC plus release of precomputed secret-shared chain values.
- This is much closer to a FROST-like operational experience than I initially expected.

For **stateless FORS+C signing**:

1. The signer searches over `ctr`.
2. Each trial computes `R = PRF_msg_ctr(SK.prf, PK.seed, opt_rand, ctr, m)`.
3. Therefore each trial needs a secret-key PRF evaluation.

Implication:

- the expected secret online work is about `2^22` HMAC evaluations.
- this is the main reason the stateless fallback is not a good first threshold target.

### 3. Current parameter choices strongly affect threshold feasibility

The current spec choices are optimized for single-signer tradeoffs, not threshold signing.

#### WOTS+C grinding cost

I computed the exact probability of hitting the target sum:

- SHRINCS-B (`w = 256`, `l = 16`, `S_wn = 2040`)
  - success probability per trial: about `0.0013369`
  - expected trials: about `748`
- SHRINCS-L (`w = 4`, `l = 64`, `S_wn = 140`)
  - success probability per trial: about `1.61e-7`
  - expected trials: about `6.22e6`

Important nuance:

- for the **stateful path**, this grinding is public, not MPC-secret;
- for the **stateless FORS+C path**, the expensive secret part remains.

Threshold conclusion:

- `SHRINCS-B` is the better current choice if we want minimal stateful signature size.
- `SHRINCS-L` is not automatically disqualified for threshold stateful signing, because its huge grinding cost is public, but it is still operationally awkward.
- If we are willing to define an `MPC` parameter set, `S_wn` should be moved much closer to the mean, because threshold signing cares far more about signer latency than verifier hashing.

For example, with `w = 4`, `l = 64`:

- target sum `96` gives about `22.5` expected trials,
- target sum `100` gives about `24.8`,
- target sum `104` gives about `33.4`,
- target sum `140` gives about `6.22e6`.

### 4. Key generation / public-key computation is a serious bottleneck

Using the spec formulas, the rough number of secret `Tw/PRF` calls for naive full keygen is:

- SHRINCS-B:
  - one WOTS public key: `l * w + 1 = 4097`
  - stateful root: about `651,581`
  - top stateless root: about `16,785,407`
  - full keygen total: about `17,436,989`
- SHRINCS-L:
  - one WOTS public key: `257`
  - stateful root: about `53,405`
  - top stateless root: about `1,056,767`
  - full keygen total: about `1,110,173`

This is why I do **not** think current full dealerless threshold keygen for SHRINCS-B is likely to meet a strict 1-minute setup target with general malicious SHA-256 MPC.

### 5. Stateful precomputation storage is small enough to be practical

If we precompute and secret-share all stateful WOTS chain values:

- SHRINCS-B:
  - `(hsf + 1) * l * w * n = 159 * 16 * 256 * 16`
  - about `10,420,224` bytes
  - about `9.94 MiB`
- SHRINCS-L:
  - `207 * 64 * 4 * 16`
  - about `847,872` bytes
  - about `0.81 MiB`

This is small enough that a threshold-stateful design can store all future chain intermediates per key.

That is a major positive result.

## What Seems Feasible

## A. Best Near-Term Target: Threshold Stateful SHRINCS

This is the design I would pursue first.

### High-level idea

- Run a one-time setup to create a shared SHRINCS key.
- Precompute and distribute secret shares of all **stateful** WOTS chain intermediates.
- Make the stateful UXMSS authentication data public or locally cached.
- During signing, do only:
  - threshold `PRF_msg`,
  - public digest / public grinding,
  - release and reconstruct the precomputed chain values for the chosen `q`.

### Why this is attractive

- It gives a **single standard SHRINCS stateful signature** under one public key.
- It supports natural `t-of-n` thresholding using Shamir shares.
- The online protocol can be short and simple.
- The online MPC footprint is small.

### Why this is not MuSig2

- parties are not aggregating independent public keys;
- parties are co-owning one derived SHRINCS key and jointly producing one standard signature.

This is a threshold signer, not a MuSig-style key aggregation protocol.

### FROST-like operational analogue

Operationally, a threshold stateful signer can still feel FROST-like:

1. coordinator reserves the next unused `q`;
2. active signers run one threshold HMAC to derive `R`;
3. everyone computes `digest` and `ctr` publicly;
4. signers release shares for the required chain positions for that `q`;
5. coordinator reconstructs the standard signature.

That is the closest realistic analogue to FROST for current SHRINCS.

ASCII picture:

```text
threshold-stateful signing flow

message m
   |
   v
reserve next q  ------------------------------+
   |                                          |
   v                                          |
threshold PRF_msg ------------------> R       |
   |                                          |
   +-------------------------------> everyone computes:
                                      H_msg(R, m)
                                      H_grind(..., ctr)
                                      chosen WOTS positions
                                               |
                                               v
                               release precomputed shares for (q, positions)
                                               |
                                               v
                                reconstruct WOTS+C signature + UXMSS auth path
                                               |
                                               v
                                  standard SHRINCS stateful signature
```

## B. Practical but Less Attractive Baseline: Dealer / CRV Style Stateful Thresholding

The Kelsey-Lang-Lucks approach is very relevant:

- strong fit for stateful HBS;
- standard-verifier output;
- low online work;
- but requires a trusted dealer / large public correction string.

For current SHRINCS stateful lifetimes, the storage blow-up is much less scary than for large XMSS/LMS instances.

I do **not** recommend this as the main goal, but I do recommend keeping it as a fallback baseline:

- if dealerless preprocessing proves too slow,
- or if you need an earlier demonstration of threshold SHRINCS behavior.

## C. Full Threshold SHRINCS Including Stateless Fallback

This is the hard target.

Main blocker:

- FORS+C grinding is tied to secret `PRF_msg_ctr`, so the stateless path needs millions of secret PRF evaluations online on average.

My view:

- do not try to solve this in phase 1;
- treat it as a separate research problem;
- most likely it will require changing the stateless component or the parameter set.

## D. Exact MuSig2-Like Multi-Key Aggregation

I do not think this is the right primary goal.

Reasons:

- current SHRINCS lacks the linear algebraic structure that MuSig2/FROST exploit;
- recent work on hash-based multisignatures does not recover a MuSig2-like design, it moves toward other constructions;
- the linear-hash-functions literature reinforces that efficient threshold/multisignature designs come from the right algebraic structure.

Conclusion:

- target **threshold ownership of one SHRINCS public key**, not key aggregation of many independent SHRINCS public keys.

## Potential SHRINCS Modifications For MPC-Friendliness

This section is about **scheme-level and parameter-level changes** that would make SHRINCS easier to thresholdize with MPC.

The main design objective is to reduce one or more of these costs:

- secret online work;
- secret setup / key-generation work;
- protocol round complexity;
- precomputed storage;
- verifier incompatibility risk.

The three most important observations are:

- The worst current bottleneck is not "hash-based signatures in general", but the specific fact that **stateless FORS+C grinding currently sits behind a secret `PRF_msg_ctr`**.
- The easiest way to make SHRINCS MPC-friendly is to make it **more stateful**.
- The cleanest way to make it arithmetic-MPC-friendly is to move away from SHA-256/HMAC-SHA-256 and toward an **AO hash family**, but that is a much larger redesign.

### Short List

If I rank the modifications by practical relevance:

1. Move FORS grinding out of the secret PRF path and into a public countered hash.
2. Make the main threshold path fully stateful, and treat recovery separately.
3. Revisit WOTS / target-sum / lifetime parameters for threshold signing.
4. Consider replacing FORS+C with PORS+FP only if stateless fallback remains a requirement.
5. Switch to an AO hash only if you are willing to define a new SHRINCS-family variant rather than preserve current conservatism and compatibility.

### 1. Move The FORS Grinding Counter Out Of `PRF_msg_ctr`

This is the single most targeted modification if you want to keep a stateless fallback.

Current SHRINCS stateless signing does:

- `R = PRF_msg_ctr(SK.prf, ..., ctr, m)`
- `digest = H_msg_fors(..., R, ..., m)`
- accept only if the FORS grinding condition is met.

That means every grinding attempt requires a **secret-key PRF evaluation**.

#### MPC effect

This is exactly why current stateless threshold signing is so unattractive:

- expected work is about `2^a = 2^22` secret PRF evaluations on average;
- in threshold MPC, that becomes millions of expensive secret evaluations online.

#### Better MPC-oriented variant

Instead, use a two-phase structure similar to stateful WOTS+C:

1. Compute one secret randomizer:
   - `R = PRF_msg(SK.prf, PK.seed, opt_rand, m)`
2. Run a **public** search over:
   - `digest = H_msg_fors(PK.seed, PK.root, R, m, ctr)`

where `ctr` is public and included in the signature.

#### Why this helps

- secret online work drops from roughly `2^22` PRFs to **one** PRF;
- the remaining `2^22` search is public CPU work, which is unpleasant but not an MPC disaster;
- this directly attacks the main blocker without discarding statelessness.

#### Cost

- signature format changes because `ctr` must be carried or otherwise encoded;
- security analysis changes;
- `2203.pdf` notes that "counter in the message hash" and "counter in the PRF" have different proof ergonomics;
- you lose the current "all grinding hidden inside `R`" shape.

#### My view

If you want to preserve the current high-level SHRINCS architecture while making threshold stateless signing even remotely plausible, this is the **highest-leverage modification**.

### 2. Replace The Secret Per-Signature PRF Randomizer

Current SHRINCS uses `SK.prf` to derive `R`.

For threshold MPC, that means:

- the stateful path still needs one threshold HMAC online;
- the stateless path needs many threshold HMACs unless modified as above.

One stronger modification is to remove or weaken the role of `SK.prf` in online signing:

- use jointly generated randomness from the signers;
- or use a public counter / salt generated by commit-reveal;
- or replace HMAC-SHA-256 with a PRF more natural for the chosen MPC backend.

#### Benefit

- for the stateful path, online secret computation can fall essentially to zero;
- after precomputation, signing becomes "public transcript + share release".

#### Risks

- this is a deeper proof change than moving the FORS counter;
- the randomness source becomes biasable unless the protocol is carefully designed;
- malicious signers can try to force retries or aborts if randomness is not committed correctly.

#### My view

This is a strong option for a threshold-only variant, but I would do it **after** the simpler FORS counter move, not before.

### 3. Remove FORS Entirely And Accept A Purely Stateful Scheme

This is the most radical simplification and the most natural MPC-friendly direction.

What this means:

- the signature scheme becomes "just" a stateful XMSS/UXMSS-family construction;
- the stateless fallback disappears;
- threshold signing becomes much easier because the few-time layer disappears entirely.

#### Benefit

- no stateless few-time signature;
- no stateless grinding;
- no need to manage two fundamentally different signing modes;
- the whole scheme becomes much closer to the threshold-stateful design already identified as the best near-term target.

#### Cost

- you lose the main SHRINCS product feature:
  - recovery from seed into stateless-only mode;
- backups must include state, or recovery must use a different mechanism;
- wallet UX becomes more like XMSS/LMS and less like a Bitcoin wallet recovered from a static seed phrase.

#### Implication for MPC

This is the modification that most directly aligns with threshold operation:

- threshold signers can coordinate state anyway;
- the main operational problem shifts from cryptography to crash-safe state management;
- precomputation works very well in this model.

#### My view

If you are willing to give up "single-key stateless recovery", then this is the **cleanest** path to an MPC-friendly SHRINCS-like system.

### 4. Remove FORS But Keep A Stateless Same-Key Fallback

This sounds attractive at first, but I do **not** think it is a good direction.

Without FORS, the bottom WOTS/XMSS leaf becomes effectively one-time again. In a stateless scheme, leaves must then be selected pseudorandomly and collisions must be negligible, because leaf reuse is catastrophic.

This creates a birthday-bound problem.

#### Inference from the birthday bound

If a stateless scheme uses `2^h` possible one-time leaves and you want to issue `q_s` signatures with negligible collision probability, then very roughly:

- collision probability is about `q_s^2 / 2^(h+1)`;
- so to make it at most `2^-s`, you need roughly:
  - `h >= 2 log2(q_s) + s - 1`.

For `q_s = 2^20`, this gives:

- about `h = 71` for only `2^-32` collision probability;
- about `h = 103` for `2^-64`;
- about `h = 167` for `2^-128`.

By contrast, the current SHRINCS stateless path uses `hsl = 24`.

If we treat the current `2^24` bottom-level possibilities as direct one-time leaves and try to produce `2^20` stateless signatures, the birthday estimate gives a collision probability essentially equal to `1`.

#### What this means

Removing FORS while insisting on:

- statelessness,
- same-key recovery,
- and meaningful long-term security

would force a **much larger hypertree**.

That would increase:

- signature size;
- verification cost;
- setup / precomputation complexity;
- and design complexity.

#### My view

This is the most important implication of "remove FORS":

- **remove FORS + remain stateless** is not a small tweak;
- it is effectively a different scheme with a much larger tree requirement.

I would not pursue this route.

### 5. Replace FORS+C With PORS+FP

This keeps a few-time stateless layer, but changes the concrete construction.

From `2203.pdf`:

- PORS+FP can produce shorter signatures than FORS+C;
  - `PORS+FP` stands for **PRNG to Obtain a Random Subset with Forced Pruning**;
- it uses one larger tree and compressed authentication data via Octopus;
  - `Octopus` is the path-compression procedure that merges the authentication data for many opened leaves into one smaller combined node set;
- it requires a more complex hash-to-subset mapping and grinding condition.

`2203.pdf`'s example parameter sets for `2^20` signatures show that WOTS+C + PORS+FP can be noticeably smaller than WOTS+C + FORS+C, but with significantly higher expected grinding.

Roughly, the table there compares:

- WOTS+C + FORS+C:
  - signature size about `3176` bytes
  - expected grinding about `6.7e4` hashes
- WOTS+C + PORS+FP:
  - signature size about `2856` bytes
  - expected grinding about `5.3e5` hashes

So PORS+FP buys size mainly by accepting a materially harsher search process.

#### Why it may help

- fewer signature bytes;
- potentially better size tradeoff than FORS+C.

#### Why it may not help MPC much

- if grinding remains behind a secret PRF, you keep the same threshold bottleneck;
- even if grinding is made public, PORS+FP still increases public search pressure;
- the scheme and its implementation become more complicated.

#### My view

PORS+FP is a plausible **size optimization**, not an obvious **MPC optimization**.

If you already decide to keep a stateless fallback and are willing to modify the few-time layer, then:

- first move the counter out of the secret PRF;
- only then compare FORS+C against PORS+FP.

### 6. Switch To An MPC-Friendly Hash Family

This is the cleanest cryptographic modification for arithmetic MPC, but also the biggest departure from current SHRINCS.

Candidates discussed in the sources include:

- Poseidon2
- Rescue / Rescue-Prime style families
- Hydra

`2290.pdf` focuses on Poseidon2 and shows that threshold hash-chain evaluation becomes practically viable with AO hashes in arithmetic MPC. In a 3-party setting, it reports sub-second to few-second threshold signing results for appropriately chosen stateful hash-based signatures under moderate network latency.

#### Benefit

- huge improvement for arithmetic secret-sharing MPC;
- much better alignment with Beaver-triple style preprocessing;
  - "Beaver-triple preprocessing" means the standard arithmetic-MPC approach where the expensive correlated randomness for future multiplications is prepared offline;
- the whole system becomes more "native" to the existing arithmetic MPC world.

#### Cost

- not a drop-in change;
- security confidence is more conservative with SHA-256 than with newer AO hashes;
- verifier implementation changes materially;
- field-element packing can slightly bloat signatures.

There is also a direct single-party performance tradeoff. The `Hash-Based Multi-Signatures for Post-Quantum Ethereum` paper notes that its Poseidon2-based instantiations are significantly slower than SHA-3-based counterparts and that their signatures are slightly larger because outputs are vectors of field elements rather than bytes.

#### My view

This is the right move only if you are ready to define a new **MPC-oriented SHRINCS variant**, not if your main goal is to preserve the current conservative SHA-256-based design.

### 7. Revisit WOTS / Encoding Parameters For Threshold Signing

Current SHRINCS parameters are tuned for Bitcoin-style verifier costs and signature size, not for threshold setup cost.

#### Changes worth considering

- reduce `w` if setup cost dominates;
- move `S_wn` closer to the average value to reduce grinding;
- use threshold-oriented target-sum encodings rather than verifier-optimized ones;
- reconsider `hsf` and `hsl` separately for threshold deployments.

#### Why this matters

For threshold signing:

- signer latency matters much more than single-signer verifier optimization;
- setup cost matters much more than in the non-threshold setting;
- public grinding that is acceptable on one machine can still be annoying when many devices must coordinate.

#### Additional note on "top-of-the-hypercube" style encodings

Recent work on generalized XMSS and incomparable encodings improves verification cost by mapping messages toward the top of larger chains.

That is interesting, but from an MPC perspective:

- it primarily helps the verifier, not setup;
- larger chains are usually bad for secret precomputation cost;
- it becomes more attractive only if chain values are fully precomputed anyway and verifier cost is the main design objective.

So I would treat these encodings as a **second-order optimization**, not a first-order MPC fix.

### 8. Lower The Stateless Fallback Budget

Current SHRINCS stateless parameters are designed to support up to about `2^20` fallback signatures.

For a threshold wallet, that may be excessive if the stateless mode is truly an emergency path.

Possible modification:

- keep the stateful main path;
- keep a stateless fallback;
- but reduce the fallback lifetime drastically.

#### Benefit

- smaller stateless tree;
- potentially smaller few-time parameters;
- smaller overall recovery-mode burden.

#### Cost

- weaker emergency capacity;
- wallet policy becomes more important;
- "seed recovery forever" becomes "seed recovery for a bounded number of emergency spends".

#### My view

This is an underappreciated design knob.

If the threshold stateful path is the normal mode, the stateless fallback does not need to be provisioned like a primary signing mode.

### 9. Separate The Recovery Mechanism From The Main Signing Key

This is not a pure signature-level modification, but architecturally it may be the cleanest compromise.

Instead of forcing one public key to support both:

- threshold-friendly stateful signing, and
- seed-only stateless recovery,

you can separate them:

- main path: threshold stateful key;
- backup path: separate recovery key / script path / covenant-like recovery policy / different signature scheme.

#### Benefit

- the main key can become much more MPC-friendly;
- you can remove FORS from the main path without giving up recovery entirely.

#### Cost

- you lose the elegance of one-key dual-mode SHRINCS;
- script / wallet / policy complexity increases;
- on-chain design may become more complicated.

#### My view

If preserving recovery UX is more important than preserving exact SHRINCS structure, this is a very strong option.

### 10. Add Verifiability Hooks For Threshold Use

This is a thresholdization modification rather than a pure signature modification, but it matters.

`2290.pdf` explicitly notes that threshold HBS over MPC still lacks a good mechanism for validating participants' partial contributions before the expensive computation completes.

Possible additions:

- commitments to precomputed chain shares;
- auxiliary Merkle commitments over precomputed values;
- proofs that released chain shares are consistent with the setup;
- transcript binding for `(message, q, ctr)`.

#### Benefit

- much better malicious robustness;
- fewer expensive failed signing sessions.

#### Cost

- more metadata and setup complexity;
- potentially larger local state.

#### My view

This should be considered part of any serious threshold design, even if it is not part of the signature core.

### 11. A More Radical Direction: Replace The Stateless Layer With A LeanSig-Like Stateful Construction

This is really a "SHRINCS-v2" idea.

The message from `2290.pdf` is important:

- stateful generalized-XMSS / LeanSig-style schemes with AO hashes are much more promising for threshold MPC than SPHINCS+-style stateless designs;
  - here `LeanSig` refers to the recent family of stateful generalized-XMSS-style hash-based signatures built to be much friendlier to threshold MPC than stateless SPHINCS-style designs.

That suggests a possible conclusion:

- if threshold signing is the main goal,
- and seed-only stateless recovery is secondary,
- then the right long-term answer may simply be:
  - stop trying to preserve the stateless SPHINCS-like layer.

#### My view

If you want the most MPC-friendly design, you should expect the final answer to drift away from current SHRINCS and toward something more like:

- stateful generalized XMSS / LeanSig,
- threshold precomputation,
- AO hash,
- explicit recovery handled separately.

### Recommendation Inside This Modification Space

If I turn the above into concrete guidance:

- **Best targeted patch while keeping the current SHRINCS spirit**
  - move FORS grinding to a public countered hash;
  - reduce the fallback budget;
  - revisit target-sum parameters.

- **Best simplification for threshold MPC**
  - remove FORS and accept a purely stateful threshold scheme;
  - provide recovery through architecture, not through the same signature core.

- **Best clean-slate redesign**
  - move to a LeanSig/generalized-XMSS style construction with an AO hash.

### Decision Matrix

The table below is meant as a decision aid, not a proof claim.

Interpretation:

- `MPC gain`: how much the change helps threshold MPC in practice.
- `Security / proof impact`: how much new proof or security work the change likely creates.
- `Compatibility impact`: how far the change moves away from current SHRINCS structure and wire format.
- `Priority`: my recommendation for research sequencing.

| Modification | MPC gain | Security / proof impact | Compatibility impact | Main upside | Main downside | Priority |
| --- | --- | --- | --- | --- | --- | --- |
| Move FORS grinding from secret `PRF_msg_ctr` to public countered `H_msg_fors` | High | Medium | Medium | Removes the worst online secret bottleneck in stateless threshold signing | Changes signature format / analysis and keeps large public search | Highest |
| Keep current SHRINCS structure but lower stateless fallback budget | Medium | Medium | Low-Medium | Shrinks the emergency path without redesigning the whole scheme | Gives up "very large" stateless recovery capacity | High |
| Revisit `w`, `S_wn`, `hsf`, `hsl` for threshold-oriented parameters | Medium-High | Medium | Medium | Directly attacks setup cost and public grinding pain | May worsen verifier cost or signature size | High |
| Replace per-signature secret randomizer with joint randomness / commit-reveal | Medium-High | High | Medium | Can reduce online secret work almost to zero on the stateful path | Harder bias-resistance and proof story | Medium |
| Remove FORS and accept a purely stateful design | Very High | Medium | High | Biggest simplification for threshold MPC | Loses same-key stateless recovery | High if recovery can be redesigned |
| Remove FORS but still require stateless same-key fallback | Negative | High | Very High | Simpler conceptual core on paper | Forces a much larger hypertree because of one-time leaf collision risk | Do not pursue |
| Replace FORS+C with PORS+FP | Low-Medium | Medium-High | Medium | Better signature size tradeoff in some regimes | More complex mapping and usually harsher grinding | Low-Medium |
| Switch from SHA-256 / HMAC-SHA-256 to an AO hash family such as Poseidon2 | Very High | High | Very High | Best fit for arithmetic MPC and the clearest path to practical malicious MPC | Major redesign and weaker "conservative hash" story | High for clean-slate, low for compatibility-preserving |
| Separate recovery from the main signing key / script path | High | Medium | High | Lets the main threshold key become strongly stateful and MPC-friendly | More wallet / script / policy complexity | High |
| Add threshold verifiability hooks for precomputed shares / sessions | Medium | Medium | Low-Medium | Improves malicious robustness and reduces wasted sessions | More setup metadata and local state | High |
| Replace the stateless layer with a LeanSig-like stateful construction | Very High | High | Very High | Most promising long-term architecture for threshold MPC | Effectively a SHRINCS-v2, not a tweak | High for long-term research |

A compressed reading of the table is:

- If you want the **best modification while preserving current SHRINCS ideas**, move the FORS counter into the public hash and reduce the fallback budget.
- If you want the **best threshold-MPC design**, remove FORS from the main path and handle recovery separately.
- If you want the **best clean-slate cryptographic fit for MPC**, move toward LeanSig-style stateful design plus an AO hash.

### Bottom Line On Removing FORS

The implications of removing FORS depend entirely on what you keep in exchange.

- If you remove FORS **and accept a purely stateful design**, the scheme becomes dramatically more MPC-friendly.
- If you remove FORS **but still demand a stateless same-key fallback**, you inherit a birthday-bound problem that forces a much larger hypertree and likely ruins the elegance of the current SHRINCS parameter tradeoff.
- If you remove FORS **and replace recovery with a separate mechanism**, the result may be much better aligned with threshold MPC than current SHRINCS.

So my careful conclusion is:

- **removing FORS is good if the scheme becomes more stateful;**
- **removing FORS is bad if you still want the same kind of stateless backup path.**

## Assessment of Signer-Partitioned WOTS Chains

This section assesses the idea:

- partition the WOTS chains across multiple signers;
- each signer contributes the end-of-chain values for the chains it owns during key generation;
- the combined endpoints form one standard WOTS public key;
- during signing, each signer reveals the signature values only for the chains it owns.

I will call this idea **signer-partitioned WOTS chains**.

### Formalization Of The Idea

Suppose a WOTS-style key has `l` chains.

Assign each chain index `j in [0, l-1]` to some signer `owner(j)`.

For chain `j`:

- the owner samples the chain start `x_j`;
- the owner computes the chain endpoint `y_j = chain(x_j, 0, w-1)`.

Then:

- the public key is constructed exactly as in standard WOTS from the vector of endpoints `(y_0, ..., y_{l-1})`;
- to sign a digit vector `a = (a_0, ..., a_{l-1})`, the owner of chain `j` publishes:
  - `z_j = chain(x_j, 0, a_j)`;
- the combined signature is the vector `(z_0, ..., z_{l-1})` together with the usual randomness / counter fields.

So the proposal keeps the **standard verifier format** at the WOTS layer.

### First Reaction

At first glance this looks attractive because:

- no garbled circuits;
- no MPC for chain evaluation;
- standard public key and standard signature shape;
- natural `n-of-n` coordination story.

Correctness is not the problem. Correctness is fine.

The problem is **unforgeability under partial corruption**.

### Correctness

If all signers cooperate honestly:

- key generation works;
- the verifier reconstructs the same WOTS public key as in the single-signer case;
- the combined signature verifies exactly as a standard WOTS / WOTS+C signature.

So as a pure cooperative signing procedure, the idea works.

### Why The Naive `n-of-n` Security Fails

The security issue is simple:

- a signer who owns a chain knows the full secret for that chain;
- after one honest signature is seen, an adversary can hash **forward** on any honest-revealed chain value;
- and on any corrupted-owned chain, the adversary can sign **arbitrarily**, because it knows the chain start.

That means the checksum / constant-sum mechanism only helps if the attacker is forced to go backwards on at least one chain it does **not** control.

In the signer-partitioned construction, that is generally false.

### Explicit Attack On WOTS+C

Let:

- `H` be the set of chains owned by honest signers;
- `C` be the set of chains owned by corrupted signers.

Assume the adversary sees one valid signature on digit vector `a = (a_j)_j`, where:

- each `a_j` is in `[0, w-1]`;
- `sum_j a_j = S_wn`.

To forge a second signature, the adversary wants another vector `b != a` such that:

- `sum_j b_j = S_wn`;
- for every honest-owned chain `j in H`, we have `b_j >= a_j`;
- for corrupted-owned chains `j in C`, the adversary can output any valid `b_j` because it knows the chain starts.

If those conditions hold, then:

- on honest chains, the adversary just hashes the observed `z_j` forward from `a_j` to `b_j`;
- on corrupted chains, it computes the signature values from scratch.

So the attack succeeds whenever there is:

- at least one honest-owned chain with headroom:
  - `a_j < w-1` for some `j in H`;
- and at least one corrupted-owned chain with positive mass:
  - `a_j > 0` for some `j in C`.

Then the adversary can simply choose:

- increase one honest-owned digit by `1`;
- decrease one corrupted-owned digit by `1`;
- keep all other digits unchanged.

The new vector still satisfies the same constant-sum condition.

This already breaks the intended `n-of-n` security model.

### Why This Is Not A Corner Case

The above failure is not pathological.

For ordinary WOTS+C parameters, after one random valid signature:

- some corrupted-owned chains will almost certainly have positive digit values;
- some honest-owned chains will almost certainly have room to increase.

So the attacker usually gets a forgery after seeing **one** honest signature.

The only cases where the attack fails are degenerate states such as:

- every honest-owned chain is already at `w-1`, or
- every corrupted-owned chain is already at `0`.

Those are not stable security barriers.

### Intuition In One Sentence

WOTS+C's constant-sum trick guarantees that **some chain somewhere** must go backwards for a forgery.

It does **not** guarantee that the backwards step lands in a chain owned by an honest signer.

That is why simple chain partitioning is insecure.

### The Same Problem Exists Beyond WOTS+C

This is not just a WOTS+C problem.

For checksum-based WOTS/WOTS+:

- the checksum guarantees that some chain must decrease globally;
- but if all decreasing chains can be chosen inside the corrupted-owned subset, the adversary still wins.

So the problem is structural:

- a **global** monotonicity constraint is not enough for multi-owner security;
- you would need a constraint that forces a decrease inside every honest-owned block.

That is a much stronger condition and essentially pushes the design toward redundancy, per-signer encodings, or secret sharing.

### Can It Be Salvaged For `n-of-n`?

Not in the simple form above.

To make `n-of-n` secure, you would need every distinct new message to force at least one backward step in every signer's part of the secret state.

That suggests only a few directions:

- give every signer a full WOTS-like block over the whole message;
- encode the message redundantly into per-signer blocks;
- or secret-share each chain rather than assign ownership.

But then the construction is no longer the simple cheap partitioning idea.

It becomes one of:

- a multi-OTS / multi-signature style construction;
- a Boolean-share / CRV construction;
- or general MPC / secret-sharing of the underlying chain values.

### Threshold Extension Is Even Worse

For `t-of-n`, the naive ownership idea gets harder, not easier.

To support threshold signing, each chain must somehow be recoverable from any authorized subset.

The obvious options are:

- replicate chain ownership across enough parties;
- assign chains to quorums;
- or secret-share each chain value.

These map directly to known expensive directions:

- quorum assignment causes combinatorial blow-up;
- chain sharing becomes the `2022/241` Boolean-share / CRV style;
- secret-sharing chain values returns to MPC-style threshold signing.

So the threshold version of the simple idea does not avoid the known hard parts. It just recreates them in another form.

### Closest Prior Art

I do **not** know a source claiming the exact simple chain-partition idea as a secure threshold scheme.

The closest things I found are:

- [`2203.pdf`](https://github.com/BlockstreamResearch/shrincs-cpp/blob/a5baf3d30352755057e6a30f2bd2bc13adc43070/2203.pdf), Section 15.1:
  - "Multi-Signatures via Multi-OTS/FTS"
  - each user has its own WOTS / FTS material and the results are combined at a higher level;
  - this is closer to "everyone has their own OTS contribution" than to splitting one WOTS across owners.
- Distributed and Threshold Hash-Based Signatures (`ePrint 2022/241`):
  - https://eprint.iacr.org/2022/241.pdf
  - this splits **each secret value** into XOR shares plus a CRV share;
  - it is much heavier than your idea, but it directly addresses the security issue that the naive ownership split leaves open.
- Hash-Based Multi-Signatures for Post-Quantum Ethereum (`ePrint 2025/055`):
  - https://eprint.iacr.org/2025/055.pdf
  - this goes in the non-interactive aggregation direction via succinct arguments, again avoiding the naive chain-ownership split.

My best assessment is:

- the exact idea is probably best viewed as an intuitive but insecure variant;
- it is close enough to known themes that I would **not** treat it as a likely new secure construction;
- the reason there is no obvious literature championing it is probably that the simple form breaks too easily.

### Useful Takeaway From The Idea

Even though the naive construction fails, the idea is still useful because it identifies the real design requirement:

- a standard WOTS verifier does not care who created each chain value;
- therefore the whole problem is not correctness, but ensuring that every successful forgery must require a backward step in secret material that the adversary does not control.

That points toward:

- secret-sharing individual chain values;
- per-signer redundant encodings;
- or a different higher-level multi-signature construction.

### Bottom Line

The signer-partitioned WOTS-chain idea is:

- **correct as a cooperative signing procedure**;
- **not secure as a real `n-of-n` threshold construction in its naive form**;
- **even less promising for `t-of-n` without collapsing into known heavyweight techniques**.

So my conclusion is:

- nice intuition;
- not a viable replacement for MPC / secret sharing by itself;
- closest in spirit to existing multi-OTS and share-based lines of work, but not something I would treat as a secure new threshold design.

An even shorter intuition for why it fails is:

- a signer in this construction does **not** authorize one exact message digest;
- it only authorizes the subset of digests whose coordinates on that signer's owned chains are fixed, while the other coordinates remain free;
- the other participants can then steer those free coordinates to another valid digest / encoding;
- so the signer is really signing a whole family of messages, not a single message.

That is the opposite of what a secure threshold signature share must do.

## MPC Backend Fit

## For Current SHRINCS

Current SHRINCS is SHA-256 centric, so the natural backend is:

- boolean / mixed circuit MPC;
- malicious security with abort is acceptable initially;
- threshold HMAC is the only online secret primitive that really matters for the stateful path.

Frameworks worth using as research vehicles:

- MP-SPDZ
- EMP / malicious 2PC (two-party computation) style tools
- MOTION
- SCALE-MAMBA

But there is an important caveat:

- many practical MPC stacks use classical OT (oblivious transfer) / AES-based components out of the box.
- that is fine for benchmarking and architecture work, but **not enough** for your final security target.

## For A Future MPC-Oriented Variant

If you eventually define a new SHRINCS-like scheme using Poseidon2 or another AO primitive:

- arithmetic secret-sharing MPC becomes the right backend;
- the `2290.pdf` results become directly relevant;
- the design space gets much better for malicious-secure threshold signing.

This is the clean-slate path, not the compatibility-preserving path.

## Post-Quantum Security Requirement

Your requirement was:

- malicious security assumptions;
- MPC, and OT if used, must be post-quantum secure.

My current interpretation:

- honest-majority information-theoretic protocols are preferable if they fit the threshold policy;
- if dishonest-majority / 2PC / OT-based subprotocols are used, the OT stack must be replaced by a PQ-secure one.

Important warning:

- popular practical frameworks are not usually PQ-secure end to end out of the box.
- `2290.pdf` explicitly notes that even "information-theoretic" protocol implementations in MP-SPDZ still rely on computational components such as AES-based PRNGs.

So the final engineering target should be:

- **research and benchmark** with existing MPC frameworks first;
- then **replace the base OT / PRG / correlation generation path** with PQ-secure components before calling the system final;
  - here `PRG` means the pseudorandom generator layer used to stretch seeds into the correlated randomness consumed by the MPC engine.

The web references above show that PQ-secure OT exists, including malicious-secure directions, but plugging that into the practical MPC stack is a nontrivial work package.

## Recommended Execution Plan

## Phase 1: Freeze The Real Goal

Decide explicitly that phase 1 is:

- **threshold SHRINCS stateful signing only**
- one shared public key
- standard stateful SHRINCS signature output
- `t-of-n` threshold ownership
- malicious security with abort
- stateless fallback out of scope for thresholding

Without that scope freeze, the project will sprawl.

## Phase 2: Formalize The Protocol Model

Write a short protocol note that fixes:

- threshold policy: `t-of-n`
- corruption model: static malicious adversary
- liveness model: security with abort or robustness goal
- whether honest majority is assumed
- whether setup may exceed 1 minute
- whether the existing SHRINCS wire format must remain unchanged

This document should come before any implementation work.

## Phase 3: Build A Cost Model

Before coding MPC, produce a small cost spreadsheet / script with:

- threshold stateful setup cost
- threshold stateful online signing cost
- memory footprint per signer
- network bytes per signing round
- effect of parameter changes:
  - `w`
  - `S_wn`
  - `hsf`
  - `hsl`
  - stateless signature budget

This is where the go/no-go decision should be made for:

- current SHRINCS-B,
- current SHRINCS-L,
- one or two threshold-oriented parameter sets.

## Phase 4: Design Dealerless Setup / Preprocessing

Design a malicious-secure setup that outputs:

- secret-shared `SK.seed`
- secret-shared `SK.prf`
- public `PK.seed`
- public `PK.root`
- per-party shares of all stateful WOTS chain intermediates
- public or cached UXMSS authentication-path data for each `q`

The setup should also produce:

- commitments / consistency data for stored precomputed shares
- a signed manifest for which `q` values exist and how they are indexed

This is the hardest part of the phase-1 scheme.

## Phase 5: Design The Online Threshold Stateful Signing Protocol

Target protocol:

1. Reserve the next `q` using a crash-safe monotone state machine.
2. Run threshold `PRF_msg` to compute `R`.
3. Compute `digest` and `ctr` publicly.
4. Each signer verifies the public transcript locally.
5. Each signer releases only the shares needed for `(message, q, ctr)`.
6. Coordinator reconstructs the standard SHRINCS signature.
7. If anything fails after reservation, burn `q`;
   - meaning: permanently mark that leaf index / one-time slot as consumed and never reuse it.

This is where the FROST-like user experience should come from.

## Phase 6: State Management And Abort Handling

This deserves its own design note.

Requirements:

- no `q` reuse under crash / restart / partial failure;
- if a session reaches the "shares may have been released" point, the reserved `q` must be considered consumed;
- each signer must be able to verify:
  - the session id,
  - the message,
  - the reserved `q`,
  - the derived public `digest`,
  - the selected chain positions.

If this part is weak, the cryptography will not save the system.

## Phase 7: Parameter Revisit

I strongly recommend defining at least one threshold-oriented parameter set.

Goals:

- reduce setup cost;
- reduce public grinding latency;
- keep signatures still reasonable for Bitcoin-like environments.

Likely directions:

- lower `S_wn` toward the mean;
- consider a smaller stateless lifetime budget;
- consider whether the top stateless tree is too expensive relative to its practical use;
- consider whether FORS+C must be changed if threshold stateless fallback ever becomes a goal.

## Phase 8: Backend Work

Two-track approach:

- Track A, near-term:
  - use existing MPC framework(s) as research scaffolding;
  - benchmark one threshold HMAC online and the setup/preprocessing offline.
- Track B, final-security:
  - replace OT / correlation generation / PRG assumptions with PQ-secure ones;
  - audit exactly which parts remain classical.

Do not start with Track B. It is too early.

### Real-Network Round-Trip Observation

The current role-local SHA-256 / GMW backend is the first place where the
"simulator versus real network" gap becomes impossible to ignore.

The core issue is not just raw compute. It is the interaction pattern.

In the current distributed SHA-256 evaluator:

- the SHA-256 circuit is levelized by AND-depth;
- one authenticated opening exchange happens per nonlinear circuit level;
- future openings cannot be sent in advance, because the values opened at the
  next level depend on the wire shares produced by the previous nonlinear
  level.

This means batching helps only partially:

- we can batch many independent jobs into one SHA call;
- we can batch all nonlinear gates within one level into one opening exchange;
- we cannot remove the need for one exchange per nonlinear depth level without
  changing the backend family or the circuit itself.

The current two-block SHA-256 circuit has at least about `480` nonlinear
levels in the live traces. So with a modest real-network RTT of about
`25 ms`, the latency floor for one two-block SHA-256 call is already at least:

- `480 * 25 ms = 12 s`

before counting local compute, packing, TLS, triple expansion, or queueing.

That immediately implies rough lower bounds for one WOTS hash chain:

- `SHRINCS_L`: `W - 1 = 3`, so at least about `36 s`
- `SHRINCS_B`: `W - 1 = 255`, so at least about `51 min`

This explains why the real two-signer setup path becomes impractical even
though the local-simulator PoC looked workable: local simulation hides the
round-trip floor, while real network execution exposes it.

### Consequence For Backend Choice

This is not proof that "real MPC is too slow". It is evidence that the current
backend shape is too interactive for SHA-256-heavy work over nontrivial RTT.

So the practical backend options are:

- keep the current GMW-style backend only for very small online kernels such as
  `PRF_msg`;
- redesign the SHA backend to have much lower interactive depth;
- or switch to a backend family whose online phase has a fixed small number of
  rounds.

The most promising direction is a malicious-secure garbled-circuit style SHA
backend with a PQ-friendly OT layer.

Why this looks promising:

- SHA-256 is naturally a Boolean-circuit workload;
- garbled-circuit style protocols trade many tiny round trips for a few larger
  messages;
- this attacks exactly the currently observed bottleneck.

There is already a useful local reference point for this design style: a small
two-party SHA prototype using explicit protocol rounds and large up-front
payloads rather than one exchange per nonlinear level. That prototype is not
PQ and not malicious-ready, so it is not directly reusable as the final
backend. But it demonstrates the right latency shape.

So the concrete recommendation is:

- do not expect more batching inside the current per-level GMW evaluator to fix
  the setup problem by itself;
- if real two-signer stateful setup remains a goal, plan for either:
  - a much lower-depth SHA circuit plus a lower-round Boolean MPC backend, or
  - a backend swap to a malicious low-round garbling approach while preserving
    PQ-secure OT / base-OT assumptions.

One concrete result now backs that recommendation:

- the bounded low-round `prf_msg` spike kept the same `~1.7 .. 1.8 s`
  end-to-end runtime on the real x86-to-x86 link even after replacing the
  classical OT path with a pinned-TLS libOTe `MR_KYBER + KOS` bridge;
- the bridge was verified separately with a chosen-message self-test before it
  was trusted in the spike;
- so the "low rounds plus PQ-friendly OT" combination is no longer speculative
  in this repo.

What remains open is narrower now:

- the missing piece is not PQ OT any more;
- the missing piece is a real malicious-with-abort low-round garbling backend,
  because the current reference garbling engine still lacks authenticated
  garbling or an equivalent malicious compiler.

One more conclusion follows from the local backend inspection:

- this is not a small "finish the spike" patch any more;
- the current low-round engine has no dormant authenticated-wire,
  cut-and-choose, or circuit-commitment machinery to switch on;
- nearby malicious GC code exists in other codebases, but the locally
  available candidate does not solve the PQ side.

So the honest next step is a backend swap or a substantial new backend layer,
not more local polishing of the current reference garbler.

One bounded backend-swap study now makes that more concrete:

- a real two-machine `EMP-ag2pc` spike for the fixed split-key `prf_msg`
  kernel did succeed;
- both parties produced the exact reference
  `cd63d66c5804e69d5bad5127d763a1f42313159993a574fabc48293aa437c5d8`
  over the real link;
- the measured clean rerun was about `1.54 .. 1.78 s` end to end, with about
  `41 ms` in the online phase itself.

That matters because it proves that a ready-made malicious low-round garbling
engine can host the repo's current `prf_msg` kernel at the right latency
shape.

But the same study also showed why that swap is not done yet:

- the PQ replacement point is much deeper than a final label-transfer bridge;
- `emp::C2PC` depends on `Fpre<T>`, which directly constructs
  `LeakyDeltaOT<T>` instances for authenticated-bit preprocessing;
- `LeakyDeltaOT<T>` is a thin wrapper over `IKNP<T>`;
- `IKNP<T>` directly instantiates classical `OTCO<T>` base OT unless seed
  material is injected manually;
- so the active classical dependency sits under the malicious preprocessing
  layer itself, not at a narrow outer hook.

So the bounded `EMP-ag2pc` result is:

- yes, `Option B` is a real backend-swap candidate;
- no, it is not a thin PQ-bridge patch;
- if that path continues, it needs a deeper fork or replacement around the
  `LeakyDeltaOT` / `IKNP` / `OTCO` stack while preserving the surrounding
  malicious garbling engine.

## Phase 9: Only Then Decide About Full Stateless Thresholding

After phase-1 success or failure, revisit:

- whether to thresholdize the stateless fallback;
- whether to redesign FORS+C grinding;
- whether to move to an AO-hash / LeanSig-like construction instead.

My guess today:

- if phase 1 succeeds, the next useful move is probably **not** threshold stateless SHRINCS as currently written;
- the next useful move is probably a threshold-oriented redesign of the fallback path.

## Recommended Decision Right Now

If I had to choose one path today, it would be:

- **Primary plan**
  - build a malicious-secure `t-of-n` threshold signer for the **stateful SHRINCS path only**
  - use dealerless setup if possible, dealer-based preprocessing only as a fallback baseline
  - keep standard SHRINCS stateful signature format
  - accept that stateless fallback is not thresholdized in v1

- **Secondary research plan**
  - define an `MPC` parameter set for SHRINCS
  - rework `S_wn` and possibly the stateless lifetime / fallback path

- **Do not target first**
  - exact MuSig2-like key aggregation for independent SHRINCS keys
  - full threshold stateless fallback under current FORS+C design

## Items That Deserve Human Attention

- Is a setup / DKG (distributed key generation) time above 1 minute acceptable if signing stays below 1 minute?
- Must the threshold construction preserve the current public key and signature format exactly?
- Is thresholdizing only the stateful path acceptable for the first milestone?
- Is honest-majority security acceptable, or must the design tolerate dishonest majority?
- Are you open to a threshold-oriented SHRINCS parameter set, or do you want strict compatibility with current B/L?

## Bottom Line

There is a credible path to a useful SHRINCS threshold signer, but it is **not** "MuSig2 for SHRINCS".

The credible path is:

- one shared SHRINCS key,
- threshold ownership via secret sharing,
- heavy one-time preprocessing of the **stateful** path,
- tiny online secret work,
- strict state management,
- and no thresholdized stateless fallback in phase 1.

That is the plan I would execute first.
