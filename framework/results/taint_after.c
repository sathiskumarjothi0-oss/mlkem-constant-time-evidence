/* Does the secret stay tracked after a variable-time report?
   The same secret value s is divided, then used in a branch, in one basic block. */
#include <stdint.h>
#include <valgrind/memcheck.h>
volatile uint32_t sink;
__attribute__((noinline)) uint32_t f(uint32_t s, uint32_t d) {
  uint32_t q = s / d;          /* report 1: variable-time division on secret s   */
  if (s & 1) q++;              /* report 2: branch on the same secret s          */
  return q;
}
int main(void){ uint32_t s = 12345, d = 7; VALGRIND_MAKE_MEM_UNDEFINED(&s, 4);
  for (int i=0;i<4;i++) sink = f(s + i, d); return 0; }
