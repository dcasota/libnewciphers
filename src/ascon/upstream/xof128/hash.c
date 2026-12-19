#include "api.h"
#include "ascon.h"
#include "crypto_hash.h"
#include "permutations.h"
#include "printstate.h"
#include "word.h"

#include "nc_common.h" /* libnewciphers modification: nc_memzero() */

/* libnewciphers modification (2026-12-17): the upstream ref code squeezes a
 * fixed CRYPTO_BYTES output inside crypto_hash(). It has been generalized to
 * crypto_xof() with a caller-chosen output length; crypto_hash() keeps the
 * upstream fixed-length behaviour as a thin wrapper. */
int crypto_xof(unsigned char* out, unsigned long long outlen,
               const unsigned char* in, unsigned long long len) {
  printbytes("m", in, len);
  /* initialize */
  ascon_state_t s;
  s.x[0] = ASCON_XOF_IV;
  s.x[1] = 0;
  s.x[2] = 0;
  s.x[3] = 0;
  s.x[4] = 0;
  printstate("initial value", &s);
  P12(&s);
  printstate("initialization", &s);

  /* absorb full plaintext blocks */
  while (len >= ASCON_HASH_RATE) {
    s.x[0] ^= LOADBYTES(in, 8);
    printstate("absorb plaintext", &s);
    P12(&s);
    in += ASCON_HASH_RATE;
    len -= ASCON_HASH_RATE;
  }
  /* absorb final plaintext block */
  s.x[0] ^= LOADBYTES(in, len);
  s.x[0] ^= PAD(len);
  printstate("pad plaintext", &s);
  P12(&s);

  /* squeeze full output blocks */
  len = outlen;
  while (len > ASCON_HASH_RATE) {
    STOREBYTES(out, s.x[0], 8);
    printstate("squeeze output", &s);
    P12(&s);
    out += ASCON_HASH_RATE;
    len -= ASCON_HASH_RATE;
  }
  /* squeeze final output block */
  STOREBYTES(out, s.x[0], len);
  printstate("squeeze output", &s);
  printbytes("h", out + len - outlen, outlen);

  /* libnewciphers modification: wipe the state (the input may be secret) */
  nc_memzero(&s, sizeof s);

  return 0;
}

int crypto_hash(unsigned char* out, const unsigned char* in,
                unsigned long long len) {
  return crypto_xof(out, CRYPTO_BYTES, in, len);
}
