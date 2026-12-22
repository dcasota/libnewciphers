# Key life cycle of a provider object: what must hold at each transition

Used by step `tests` of `SKILL.md`: for every row of the audit and for every transition below
that has no test in `integrations/openssl-provider/tests/test_evp.c`, propose one. "Holder" is
anything that keeps a pointer to the object: the `EVP_PKEY`, an operation context (`kem_init`,
`sig_init` take a reference with `ncprov_key_up_ref`), a duplicated context (`sig_dupctx`),
a decoder that hands the object over (`km_load`), another thread.

| Transition | Provider entry points | Must hold | Test shape |
|---|---|---|---|
| new | `km_new_*`, `km_gen` with selection 0 (libssl's empty key for a peer share) | the object is empty; only one holder | n/a |
| first fill | `km_gen`, `km_import`, `km_set_params` (`encoded-pub-key`), decoder `dec_decode` | the object is filled by one thread before it is shared | the existing round trips |
| published | `kem_init`, `sig_init`, `sig_dupctx`, `km_load`, `EVP_PKEY_up_ref` by the application | from here on every writer must refuse or be a no-op | life-cycle test below |
| second fill, other value | `km_import`, `km_set_params`, key-management generate on a filled key | refused with an error; the key, and every context created before, still uses the old value | deterministic: set A, create a context, set B (expect failure), encapsulate / verify with the context and check against A |
| second fill, same value | the same | accepted, nothing written, freed or allocated | deterministic: set A twice, both succeed |
| adding a part | private key into a public-only key; public key into a private-only key; seed into an expanded key | refused (adding changes what a holder sees) | deterministic, per algorithm family |
| concurrent use | any reader (`kem_encapsulate`, `kem_decapsulate`, `sig_sign`, `sig_verify`, `km_get_params`, `km_export`, encoders) while a writer runs | no data race, no use after free | stress test: N threads loop on the readers of a shared key while one thread loops on the writer; run under ThreadSanitizer and AddressSanitizer (step `sanitize`) |
| dup | `km_dup`, `sig_dupctx` | the copy is a new object (or a new reference, then it is published) | the existing dup tests |
| export | `km_export`, encoders | only reads | covered by the concurrent row |
| free | `km_free`, `kem_freectx`, `sig_freectx` | the material is wiped and freed only after the last reference is gone | ASan with leak detection over the whole suite |

A proposed test names: the audit row or transition it covers, the expected result per step,
and the sanitizer under which it must also run. The skill proposes it as a patch; it is applied
only after the user agrees. A stress test that would only pass because the writer is refused is
still needed: it is what shows the refusal holds under concurrency.

The rows "second fill" and "concurrent use" exist in `test_evp.c` since the change that made
keys immutable (`test_immutable_shares`, `test_immutable_keymgmt` and `test_immutable_threads`, README of the provider,
"Keys are immutable"). Before that change the suite had readers-only thread tests, which is why
ThreadSanitizer could not see the defect (skills analysis, I1).
