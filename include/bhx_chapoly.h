#ifndef BHX_CHAPOLY_H
#define BHX_CHAPOLY_H

#include "bhlz4.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t key[32];
    bhx_aead_t aead;
} bhx_chapoly_t;

void bhx_chapoly_init(bhx_chapoly_t *c, const uint8_t key[32]);

#ifdef __cplusplus
}
#endif
#endif
