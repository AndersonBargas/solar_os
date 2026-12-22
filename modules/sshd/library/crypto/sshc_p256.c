/* NIST P-256: key derivation, ECDH and ECDSA (RFC 6979 nonces).
 *
 * Numbers are 8 little-endian 32-bit limbs. Field elements are kept fully
 * reduced in [0, p) in the plain (non-Montgomery) domain and reduced with the
 * Solinas identity for p = 2^256 - 2^224 + 2^192 + 2^96 - 1. Scalars use
 * Montgomery multiplication modulo the group order n. Points are Jacobian
 * (X/Z^2, Y/Z^3); Z = 0 encodes the point at infinity.
 *
 * Everything that touches a secret scalar or an ECDSA nonce is constant time:
 * no secret-dependent branch, index or loop count. Functions with a
 * `_vartime` suffix and the public-input checks are the only exceptions.
 *
 * That has to hold for the machine code too. GCC for Xtensa expands a 64-bit
 * addition, and a `sum < addend` carry test, into a conditional branch on the
 * carry, so the arithmetic below never adds 64-bit values or compares limbs:
 * carries come from the bitwise full-adder identity, and products are
 * accumulated as 16-bit pieces in 32-bit counters that cannot overflow.
 *
 * The code relies on >> of a negative int32_t being an arithmetic shift, as
 * GCC and Clang define it. */
#include "sshc_p256.h"
#include "sshc_p256_internal.h"
#include "sshc_sha2.h"

#define LIMBS 8U

/* X, Y and Z are contiguous so a whole point can be selected in one pass. */
typedef struct {
    uint32_t v[3U * LIMBS];
} point_t;
#define PX(p) ((p)->v)
#define PY(p) ((p)->v + LIMBS)
#define PZ(p) ((p)->v + 2U * LIMBS)

static const uint32_t P[LIMBS] = {
    0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xffffffff,
};
static const uint32_t N[LIMBS] = {
    0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0x00000000, 0xffffffff,
};
static const uint32_t ZERO[LIMBS] = { 0 };
static const uint32_t B[LIMBS] = {
    0x27d2604b, 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0, 0x769886bc, 0xb3ebbd55, 0xaa3a93e7, 0x5ac635d8,
};
/* Montgomery constants for n with R = 2^256: -n^-1 mod 2^32 and R^2 mod n. */
#define N0_INV 0xee00bc4fU
static const uint32_t N_RR[LIMBS] = {
    0xbe79eea2, 0x83244c95, 0x49bd6fa6, 0x4699799c, 0x2b6bec59, 0x2845b239, 0xf3d95620, 0x66e12d94,
};

const uint32_t sshc_p256_comb_table[SSHC_P256_COMB_ENTRIES][16] = {
    {0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81, 0x63a440f2, 0xf8bce6e5, 0xe12c4247, 0x6b17d1f2,
     0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357, 0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2},
    {0xb049e7cd, 0xcd013f88, 0xe57fdc00, 0xe8f9257a, 0xfc3a9301, 0x3be71969, 0x58cff937, 0x987f256d,
     0x6efa35d6, 0xb7254bbc, 0x07aaffdb, 0x47b46052, 0x0007e39e, 0xe860ebd6, 0x94ec505c, 0x8e926956},
    {0x5a1c3fb1, 0x59db167c, 0xbf318eb2, 0x98b3ce2a, 0xd2bc2fa6, 0x2df1c41e, 0x6ed1b2af, 0xefcc2c43,
     0x97b25513, 0x17fe07f1, 0x3734a589, 0x46824533, 0xed34f543, 0xa5384a77, 0x8d9f3863, 0xf3684f9c},
    {0xbf780c2c, 0xfdc73e83, 0x2d666817, 0xffdc6794, 0x02436893, 0xc14b66dd, 0x0d54650c, 0x6eec9567,
     0xedbfcd32, 0x089ec1a1, 0x3a07ff89, 0x79ab6615, 0x65ea0105, 0xfc281de0, 0x997732c2, 0x14bb5350},
    {0x7318188e, 0xaec90264, 0xca167099, 0x410bec28, 0x099c202b, 0xbf664d2f, 0x55fa625c, 0x13ccca34,
     0x05421c0c, 0xaa84c231, 0x6cdb0d71, 0x6b647521, 0xfb216a5e, 0xe90446b1, 0xaf46893d, 0x4b5ba5a5},
    {0x4862c5db, 0xaca2fa08, 0xa1717f8a, 0xddffc222, 0xe4e09fd2, 0xab839a14, 0x980330f5, 0xf86a9078,
     0xc1dd7dcc, 0x6890f24c, 0xea6efd98, 0xf75dccfa, 0xff9a093b, 0xba2612b8, 0x2568653c, 0x20347d0c},
    {0xcbdb1c78, 0xd3b22809, 0x30f6cda4, 0x5591c8eb, 0xbfe80f8b, 0xb6e28740, 0x40e7e7e7, 0x0f74342a,
     0x351c51f2, 0xd2968e87, 0xf5e17b5e, 0x65c5c581, 0x9d994e2e, 0x6f58f02a, 0xf5c1ec07, 0x531c0b00},
    {0x1a6b665e, 0xeb042121, 0xa7f6803a, 0x802f779e, 0x3c0804c3, 0x47501f2a, 0x4945a1d4, 0xa263919b,
     0x30bcdcfb, 0x9ee40400, 0x4c00efe2, 0xac3f83df, 0xe60d60c5, 0x2e9d3c9d, 0x2aed20fc, 0x873200bd},
    {0x8b21aa51, 0x2b52c47d, 0x5a7e870d, 0x0f503629, 0x88b45127, 0xbaa92814, 0xc402e050, 0x27d6451e,
     0x5567432d, 0x5c96ec14, 0x0f4150c7, 0xcdeb9829, 0xcdeef566, 0x5d91740c, 0x1be9e583, 0x2a58fa5e},
    {0x5788c0f6, 0xd8142dff, 0x247fde25, 0x89bf5229, 0x14e2280f, 0x5c971ddb, 0x09904e3f, 0x785b7e91,
     0x2e7e6f0b, 0x445e4519, 0x4ce293dd, 0x8789440e, 0xc797be30, 0x96b84f57, 0xfa3ea32d, 0x6b44059d},
    {0x2195a979, 0x73b7c550, 0xb8dd5813, 0x2d7ed474, 0xe104e9ac, 0xc0b9ecd2, 0xa2bd0ed8, 0xdc90d975,
     0x4dd6eb2e, 0x9fb55203, 0xc01dfde8, 0x50d554bb, 0xf0977a30, 0x4cfd3277, 0x815374c4, 0xc87ce232},
    {0xcf9a3ca9, 0xe4b541b6, 0x08b49b2f, 0x1c650587, 0xf552641e, 0xb95f91b3, 0x5c301277, 0xbddc23ac,
     0x04daba43, 0x519d0700, 0x8450cfa2, 0xc003dcc3, 0x4e48efde, 0x73a1c8f5, 0x5b04f761, 0x7d0ca942},
    {0x1703406d, 0xcb4dc35b, 0x75dac54c, 0x4fd3afc9, 0x29f02878, 0x112321eb, 0xad6b225f, 0xafb18d2f,
     0xf1776a67, 0xddf58273, 0xf6b96c2f, 0x96889755, 0x22208ffb, 0x31a8d663, 0xfcca4877, 0x5ed81c10},
    {0xe834a3c4, 0xff0e1f34, 0x1c4ab236, 0x0d59b6ae, 0x015a211b, 0x10eb194a, 0x3892ddc5, 0xed6e13e0,
     0xfb3f678d, 0xac88df04, 0x544026a9, 0x6f0fbf44, 0x619cecba, 0xcde8cd7a, 0x80d9a8cc, 0x02f322e5},
    {0x336aaf40, 0x2dc61e1b, 0x4251f5b7, 0x897e87bd, 0x6511b370, 0x2fb32023, 0x2341f499, 0x460fa9cf,
     0xcbaf01a7, 0x03e63b79, 0x44157434, 0x937e123f, 0x809e4a1a, 0x9d59226e, 0x41775e62, 0x18d6f63a},
    {0xa9aa52df, 0x3cd5f4e4, 0xb42a627f, 0x18c452b1, 0xd991ece6, 0x6dbc4189, 0x7f608bf7, 0x45a511c9,
     0x125ec16c, 0x7b52bd12, 0xd22955ce, 0x5a919b27, 0xcb625ad2, 0x3fe3337f, 0x73ea9b6d, 0x73be0ec7},
    {0x016476ea, 0xc6e4b6d0, 0xd4ec2510, 0x71b9a7e5, 0xcbe490d2, 0x1975b71e, 0xb52acd25, 0xdf6b472f,
     0x784055eb, 0xf1738716, 0xb87d399e, 0xccc7b0b3, 0x1bb51119, 0x3c9a1337, 0xa88fd593, 0xb42639e1},
    {0xc219c20b, 0x86a38d54, 0xb50a4733, 0xafcdd2ca, 0x72096638, 0xf4cf8797, 0x24ce0e94, 0xd949caa2,
     0x96f9ae13, 0x678664ae, 0xc984de46, 0x00ef5ba9, 0x8d549567, 0x622abc7f, 0x57db924d, 0x673ed500},
    {0x20b4d697, 0x41e94206, 0x29fa0df9, 0xa10fd0d9, 0x76022c38, 0xf11eb0a7, 0xa5621c63, 0xffcb7ddc,
     0x0927965a, 0x24e37b1b, 0xbd2c199e, 0x8d9fc102, 0x907f3f85, 0x862de75e, 0x5a9c778e, 0xd3985129},
    {0xb56bc451, 0x48d63748, 0xa939440a, 0x0544de81, 0x664ec19c, 0xda24eb0b, 0x41f42bf6, 0x4fb6e562,
     0x66bb5d6b, 0x21b2c80e, 0xd25bd41b, 0xa4123924, 0xbce2d418, 0x6f95f5f2, 0x4d6d91d8, 0xa9232776},
    {0xf119b8cc, 0x546a08e7, 0x8afc696a, 0x03b7d523, 0x459f70b4, 0x0a896132, 0xa86a9116, 0x57a46257,
     0xbb314c65, 0xfaa56fef, 0x74795c6d, 0xf4e61f40, 0x437850d6, 0x1a3c5652, 0x6621ec11, 0x7c4b127d},
    {0xe83cfa35, 0x6dd25e26, 0x1ff3bddc, 0x61e44da0, 0x121733fa, 0xb7b67b02, 0xfcd798ca, 0x7c48f60d,
     0x090f5154, 0x244d234a, 0x8cae33bb, 0x93b7f2fb, 0x426d1516, 0x158bf2f6, 0xa801e86e, 0xa8a947a8},
    {0x56c8815e, 0xf41e0307, 0x7d37a2f1, 0xbaf647e3, 0xfefafbf5, 0x7791eb36, 0x35b7f606, 0x158262fb,
     0x32dce9e5, 0xf6c32255, 0x361b4780, 0x6c7cd4ce, 0x3f85288f, 0xe5be5e70, 0xc98e624a, 0x4c281aa3},
    {0x7fd58ae5, 0x9d7f749e, 0x37ea57a2, 0xc78ba263, 0x4f5ab5b7, 0xb5c05127, 0x5f2d643b, 0x6fd3f54d,
     0x2116b8ce, 0x3428e311, 0x71b28987, 0xc52d1d24, 0x8299421f, 0x87f70be9, 0x64f49798, 0x0a5fd098},
    {0x4d6a3def, 0x5b2911dd, 0xb96008f1, 0x4bedd07c, 0xe36e7d64, 0xee748a6f, 0x4bbf5cf4, 0xbfc49934,
     0x8e74750f, 0x55c6f62d, 0x48919902, 0x22639f87, 0x958a248f, 0xfa01aa94, 0xed51aa40, 0x2743ae8a},
    {0xe76ccbc0, 0x75ea69cb, 0xa762deb7, 0xc9736051, 0xaf2bff4c, 0xa720d4c6, 0xbe6d6dba, 0x8e4c7b10,
     0x2f128433, 0xaf5c0efe, 0xa1fe85ec, 0x834cbf1f, 0x2685f018, 0xd321c5a6, 0x717a5340, 0xb5b09cf6},
    {0x86eb7815, 0x9cdda821, 0xce413265, 0x8c003612, 0x91b577f5, 0x8bce1fab, 0x488f730c, 0x0f3f29ff,
     0xe6960d55, 0xebb08063, 0xaecbf467, 0x1a9699e2, 0x4ce5761b, 0x6b1564a4, 0x81382996, 0x08f00ea5},
    {0x96bf8ea5, 0x6c10cdd2, 0xe8cd868f, 0xe28c488a, 0x46442d00, 0xba9226c3, 0xfa1f864b, 0x9125caed,
     0x2e21b4af, 0xf33bd66e, 0x68dbe58c, 0x12dc5537, 0xe5353044, 0xd9b85123, 0x07bc6b60, 0xf4925bde},
    {0x70514a21, 0x0d17ff39, 0xdadd80ee, 0xd2a7b5ba, 0x8126c8c4, 0x941e33c3, 0x1d57c1de, 0xb9e156d0,
     0xea8105ad, 0x220d500d, 0x0202f3ae, 0x6a2aa462, 0x3dc96356, 0x450056ab, 0x452142c3, 0x506ab6aa},
    {0x1b20d599, 0xe0cb1029, 0x10a5fba0, 0x7b1ed83d, 0x04007713, 0x7d5fb32b, 0x79c82639, 0x93bab590,
     0x49b97d9d, 0x977fa5a6, 0x3551254a, 0xa3592333, 0xa9f7a3eb, 0x8f277388, 0xe3026e2c, 0x36aba935},
    {0xc05131cd, 0xf197735b, 0x22beb567, 0x05650768, 0xf7f55b1f, 0xdbf2b189, 0x132c2614, 0xaa144c82,
     0xb3822251, 0xf41cbe14, 0xffd0afbe, 0xb1ce72b2, 0x844743fa, 0x01a14d18, 0x923739b8, 0xc1d89fe3},
    {0x0b79847d, 0xf0f679f1, 0x6bb19be6, 0x3719a8b6, 0xdc7f43d5, 0x2ddb6c3d, 0xda0982e2, 0x2800043a,
     0x908d9eda, 0xfe5b0083, 0xb8513ae9, 0xa87058db, 0x84a4dc3b, 0xb6c07965, 0x67e82909, 0x0f991746},
    {0x5f3f5b80, 0x12416a5c, 0xda522422, 0x58e903db, 0x4291867e, 0x18cc80f1, 0x7a152c2b, 0xb2035cf8,
     0x95c80ede, 0x71125691, 0xaf97c5b0, 0xbfe02568, 0x8a14e493, 0x603e1dc5, 0x749680de, 0xf12f359c},
    {0x6aa2b49d, 0x1caab0ba, 0x6f7fc502, 0x6a75a768, 0x57ea120f, 0x6a5ea5a8, 0xdb6bdf96, 0x998cd5f9,
     0x467184a9, 0xd2d7ba4c, 0x25c03723, 0xbe178e54, 0xbc389ef3, 0x6bfc1707, 0x7b7d9fb3, 0x3256a8a0},
    {0xfea77b0c, 0x40429d1b, 0x595e9a31, 0x4651a4dc, 0xe712693a, 0x8900aab1, 0x84bf612d, 0x90ea7767,
     0x0d02f2b6, 0xbdd10425, 0xfb4d594f, 0xf5583bcc, 0x5ba7b6a1, 0x75754462, 0x101e86f4, 0xd1a321d3},
    {0x5ac0b3db, 0x7a2f10b2, 0xf0b98928, 0xe6deffa0, 0xe6b0b01a, 0xb4b2939b, 0x0a3f2ca8, 0xa03e1d52,
     0x2cbead24, 0xfc779531, 0xd30fa3f9, 0xe8362908, 0xf23b00bb, 0x6f29d6f4, 0xebb82e0a, 0xea1ad22f},
    {0xe62da069, 0x6890b26c, 0x7c586265, 0xa5702319, 0x865672ab, 0xe64e19bf, 0xa07d9893, 0xa66503f5,
     0x21fe4743, 0xe4deb7c0, 0x7d7100be, 0x3bae847d, 0xe17b1d29, 0x1769fca7, 0x320afc60, 0xadba60ec},
    {0x89806e19, 0x74814e1c, 0xf9ec85de, 0x9135fc8d, 0x09afd25b, 0x0ee660a6, 0x6740a284, 0x943de3b7,
     0x622227d9, 0xdba0327f, 0xd4c486e8, 0xa524c6d6, 0x7134581a, 0x217fb779, 0xe4254a7e, 0xafa3b65f},
    {0xc4e48158, 0xa3c9d614, 0xae8fc508, 0xb26b4a98, 0x38b68e18, 0x44ef8be0, 0xdb271fcd, 0xbe9cf596,
     0x8e6f95ad, 0x737b653e, 0x9b9e4d0a, 0x73dbe6ff, 0xa4139f59, 0x4b772a8c, 0x66c67e8a, 0xa1f335e5},
    {0x2d00715b, 0x0abfa3ee, 0xc8297b47, 0xf3f65dc1, 0x00669e85, 0x4199b659, 0x23c09567, 0x7588df7f,
     0x868d3227, 0xabdf62fa, 0x8099a8fc, 0xa0844d34, 0x3babbc72, 0x3361b9c0, 0x6d5bf03b, 0xbb0357a4},
    {0xf77cf152, 0xc0b161fb, 0x8ce30043, 0x243c4fed, 0x050e20df, 0xb1b4a2d0, 0xc34999ae, 0x5a61a286,
     0x70214eb7, 0x8c7baf68, 0xf2c261fe, 0x975bca7d, 0x1ed91ae8, 0x03c6df31, 0xa1380d38, 0xe8cfaaad},
    {0x016f613c, 0xa6bcc84d, 0xc2ec4e56, 0xae5ce038, 0xf8be76b4, 0xad80f035, 0x84642dd4, 0x00456c5c,
     0xde3648c8, 0x0ef7079f, 0x68d0a170, 0x7bf0b3ab, 0x56c684e3, 0xa85c96b8, 0x91d65c88, 0xfd39b0f2},
    {0x966d28dd, 0xc79e3178, 0x89f8a2c1, 0x67ba8686, 0x4acf8d42, 0xaf1f9c6d, 0xe0847f7d, 0x2d2b4273,
     0x69130cec, 0x1d9e1a90, 0x9383e7b5, 0x95cb10fd, 0x44cc71ae, 0x73438a26, 0x1ee4ea49, 0x37eaeb10},
    {0x620c767b, 0x2a675b54, 0x5ae6598e, 0xf1235f08, 0x48a35e9b, 0x3cf6a1cd, 0xd8a1b5f8, 0xf11a113e,
     0x1742a887, 0xa401985d, 0xb6a73d9b, 0x3f83bd07, 0x82736067, 0x3c7307a0, 0x1f12fbb6, 0x64a1a66d},
    {0xd84a37de, 0x1c12b5cb, 0xc7b1ea1a, 0x56d66db4, 0x2ce31e9a, 0x852be420, 0xe40faf48, 0x17be9c2d,
     0x38cc8797, 0x735b3ccb, 0x34b1093e, 0x1f8d9d80, 0xe75b81c0, 0xd8cc6e86, 0x3fdbe697, 0x6914bf94},
    {0x0ccf3981, 0x422618c9, 0x8dab3936, 0x7f5f9610, 0x8e0a6a28, 0xca4ab750, 0xd5bab133, 0x8266e2fe,
     0xab5500f6, 0xfaa7545b, 0x5d994d86, 0xa91edaeb, 0x67fb462d, 0x0a5b194b, 0x287178ce, 0x089cfd68},
    {0x00b16f35, 0x54b44d33, 0x002d5707, 0x59988ef3, 0xd0494f94, 0x256fe1eb, 0x7f710de4, 0xaef84169,
     0x8bd49604, 0xca38fb1f, 0xbfa0b15c, 0xaec9daae, 0x642cf6dd, 0x1551365e, 0x160e8fff, 0x75b8b0fa},
    {0x01feea35, 0xb2466027, 0x317c61f1, 0xea17f580, 0x786aaceb, 0x8d71eaba, 0x1cc47dab, 0x7de7454a,
     0xff1b1266, 0x10b69d62, 0xb9ab079c, 0xe22cc59b, 0x42b2d441, 0x9a57e43f, 0xe8c85f85, 0x22340fec},
    {0xedab9cb9, 0x6033d113, 0xe69d45ee, 0x1df87ba3, 0xe4d65a03, 0x93436236, 0x3f98a508, 0x5893f6f9,
     0xaad54fab, 0xb3832e15, 0x6bc7365e, 0x3277ff0d, 0x200c4fb8, 0xe8301118, 0xd4e9384d, 0x26e471bc},
    {0x68c28f39, 0x1c1dd91a, 0xf35669ca, 0xfa494334, 0x51abb743, 0x77b40abd, 0xe7873a25, 0xee7400ba,
     0xed2309d9, 0xf15d9bf5, 0x3da8785a, 0x8a90d13f, 0x1be8b67d, 0x7e4fb96c, 0xcae9ed81, 0x196c1ba4},
    {0xc52427d8, 0x3276c5a4, 0xf5a34b64, 0x66958243, 0xf36e0d92, 0x04166798, 0xc6e9e63f, 0x43e33927,
     0xf0ca8d2b, 0x899aed76, 0x0af50dd8, 0x43b89cde, 0x5951e13b, 0x805ea21e, 0x28413043, 0xe210daa4},
    {0x98a174fc, 0xe17f627b, 0x4dfa285e, 0x5ebce1ff, 0x54c5f925, 0xc95fe23d, 0x3188ba78, 0x5ea59a09,
     0x2d2d8163, 0x6615bb54, 0x5db03d95, 0x37be4a1e, 0x4fc47762, 0xc51b5692, 0xd142931d, 0xb994ca42},
    {0x0758035b, 0xce46a165, 0xe070a0c9, 0xb33df1ad, 0x686934c9, 0xbf01fb38, 0xf0f16ed0, 0x1cba6257,
     0xee93409c, 0xe538a9b6, 0x4a6b38da, 0xd82429a1, 0xa5c215b1, 0x1488770d, 0x891d7658, 0x4ade1f8e},
    {0x51a03105, 0xbf93cda8, 0x7be433ed, 0xb14f4a60, 0xfa1c97a1, 0x0aa4c4c3, 0xbced726e, 0xfe1a6375,
     0x0409c304, 0x4db68287, 0xebf37af4, 0x08fb9622, 0xf6abdff4, 0x677003ec, 0x3fb7cc37, 0xe6b2e872},
    {0x27ade63f, 0xfe702b4b, 0xa105673a, 0x5df11a33, 0xa362b9ce, 0x0d33cb80, 0x855bb209, 0xa7bb42f5,
     0xc95fe575, 0xfdcc6096, 0x2351dec6, 0xff0e08d7, 0xbb6a5b28, 0xa3323ff5, 0x89f7a2ab, 0x2caa2dae},
    {0x51ff89bb, 0x252566b6, 0xdb973ddc, 0x453c333e, 0xd83f2cc2, 0xfbcd5a09, 0x3121dbd5, 0x187818ec,
     0x3b46b949, 0xaea1b45f, 0x55f753e0, 0x42314623, 0xb09991fa, 0xd59ab00b, 0x0ae0c8d7, 0xee05650d},
    {0x2da7eb49, 0x2096d676, 0xfb775e41, 0x6e04768e, 0xaf24f76c, 0xc3349c3d, 0xde0c90f6, 0xe6db6cca,
     0xa416fd87, 0x98aa01f5, 0x781ec427, 0x84c3270b, 0x021034b2, 0x37680f04, 0x654bf735, 0xeb90fe3c},
    {0xe4976dd8, 0xeaf7623c, 0xe29bd0b4, 0x92528b1a, 0x645cec2a, 0x78158ecd, 0xb11325e9, 0x3265ead8,
     0xc04780b7, 0x1ca27af8, 0x2465867d, 0x14ef0845, 0x2feefe38, 0xb45c1887, 0x5d8730e9, 0x7c4d96bc},
    {0xb3571976, 0x8e35bf16, 0x346864e7, 0xe2eb0c63, 0x7e9b6c7f, 0x2b7b57e0, 0x70b35a98, 0x3157cf6f,
     0x5ac49ea5, 0xfec24c14, 0x6b1a32ae, 0xc20c5690, 0x345fa335, 0xeaef7b4e, 0x4077475f, 0xb4c9655d},
    {0x6c38b3da, 0x3c3d8c9b, 0x754433e3, 0x80818302, 0xe29e542a, 0xfe68ab07, 0xd12cbb2c, 0x81a25a61,
     0x8f685647, 0x559948a7, 0x83a56574, 0xe14ebcf6, 0x7a77db0f, 0x1a606632, 0x0892ce93, 0xf49d838f},
    {0xfcf866b9, 0xf3f4e3fe, 0xe18b0ad5, 0x152a0807, 0x1b9b2e7b, 0x2ec4c706, 0xdadd006f, 0x41d7e92b,
     0x1d4b6ef7, 0xff0a8a79, 0xb2aa2f47, 0x02344dff, 0x357a0681, 0x1726d704, 0xc1bc85f4, 0x4ce6bb77},
    {0x8916a00d, 0x651ebb86, 0x001e908d, 0xba4d2da9, 0x1684fcb0, 0x5f2b68e6, 0x10ac6edf, 0xc3ff8d75,
     0xf5c49a61, 0x6997e3ea, 0xb1a4dc68, 0x8f4ff372, 0xc95c2db2, 0xbea7ce04, 0x9d10f761, 0x2accb4f4},
    {0xafcc2bef, 0xb9e437f4, 0x3ada2b53, 0x4f1fb2d6, 0xbb580c9a, 0xe6c0e12d, 0x33c7546d, 0x25183734,
     0xbfd92fb9, 0xab12d90f, 0xa185ae46, 0x2cb9b9b3, 0x9ce6f49f, 0x2a0c7a7e, 0xb48f21f2, 0x531f307f},
};

/* ---- 256-bit helpers ---------------------------------------------------- */

/* All-ones when v is non-zero, zero otherwise. */
static uint32_t mask_nonzero(uint32_t v)
{
    return 0U - ((v | (0U - v)) >> 31);
}

/* sshc_wipe for whole words, cheap enough for the innermost functions. */
static void wipe_words(uint32_t *words, unsigned count)
{
    volatile uint32_t *p = words;
    while (count--) *p++ = 0;
}

/* Column accumulator for multi-limb products. A column's value is
 * acc0 + acc1 * 2^16 + acc2 * 2^32 + acc3 * 2^48; every 64-bit product is
 * added as four 16-bit pieces, so the counters stay below 2^22 for up to 32
 * products per column and no carry ever has to be detected. */
#define ACC_DECLARE uint32_t acc0 = 0, acc1 = 0, acc2 = 0, acc3 = 0
#define PIECES_ADD_MUL(d0, d1, d2, d3, a, b) do { \
        const uint64_t product_ = (uint64_t)(a) * (b); \
        const uint32_t low_ = (uint32_t)product_, high_ = (uint32_t)(product_ >> 32); \
        (d0) += low_ & 0xffffU; (d1) += low_ >> 16; \
        (d2) += high_ & 0xffffU; (d3) += high_ >> 16; \
    } while (0)
#define ACC_MUL(a, b) PIECES_ADD_MUL(acc0, acc1, acc2, acc3, a, b)
/* Emit the low 32 bits of the column and shift the accumulator down a limb. */
#define ACC_OUT(word) do { \
        acc1 += acc0 >> 16; \
        (word) = (acc0 & 0xffffU) | (acc1 << 16); \
        acc0 = acc2 + (acc1 >> 16); acc1 = acc3; acc2 = 0; acc3 = 0; \
    } while (0)

static uint32_t big_add(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS])
{
    uint32_t carry = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        const uint32_t x = a[i], y = b[i], sum = x + y + carry;
        r[i] = sum;
        carry = ((x & y) | ((x | y) & ~sum)) >> 31;
    }
    return carry;
}

static uint32_t big_sub(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS])
{
    uint32_t borrow = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        const uint32_t x = a[i], y = b[i], diff = x - y - borrow;
        r[i] = diff;
        borrow = ((~x & y) | ((~x | y) & diff)) >> 31;
    }
    return borrow;
}

/* r = mask ? a : b, for mask all-ones or zero. */
static void big_select(uint32_t *r, const uint32_t *a, const uint32_t *b, uint32_t mask, unsigned words)
{
    for (unsigned i = 0; i < words; i++) r[i] = b[i] ^ ((a[i] ^ b[i]) & mask);
}

/* All-ones when a is zero. */
static uint32_t big_zero_mask(const uint32_t a[LIMBS])
{
    uint32_t acc = 0;
    for (unsigned i = 0; i < LIMBS; i++) acc |= a[i];
    return ~mask_nonzero(acc);
}

static void big_load(uint32_t r[LIMBS], const uint8_t bytes[32])
{
    for (unsigned i = 0; i < LIMBS; i++) r[i] = sshc_load32_be(bytes + 4U * (LIMBS - 1U - i));
}

static void big_store(uint8_t bytes[32], const uint32_t a[LIMBS])
{
    for (unsigned i = 0; i < LIMBS; i++) sshc_store32_be(bytes + 4U * (LIMBS - 1U - i), a[i]);
}

/* r = a + b mod m for a, b < m. */
static void mod_add(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS], const uint32_t m[LIMBS])
{
    uint32_t sum[LIMBS], reduced[LIMBS];
    const uint32_t carry = big_add(sum, a, b);
    const uint32_t borrow = big_sub(reduced, sum, m);
    big_select(r, reduced, sum, 0U - (carry | (borrow ^ 1U)), LIMBS);
    wipe_words(sum, LIMBS); wipe_words(reduced, LIMBS);
}

/* r = a - b mod m for a, b < m. */
static void mod_sub(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS], const uint32_t m[LIMBS])
{
    uint32_t diff[LIMBS], wrapped[LIMBS];
    const uint32_t borrow = big_sub(diff, a, b);
    big_add(wrapped, diff, m);
    big_select(r, wrapped, diff, 0U - borrow, LIMBS);
    wipe_words(diff, LIMBS); wipe_words(wrapped, LIMBS);
}

/* r = a mod m for a < 2m. */
static void mod_reduce_once(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t m[LIMBS])
{
    uint32_t reduced[LIMBS];
    const uint32_t borrow = big_sub(reduced, a, m);
    big_select(r, a, reduced, 0U - borrow, LIMBS);
    wipe_words(reduced, LIMBS);
}

/* ---- Field arithmetic modulo p ------------------------------------------ */

static void fe_add(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS])
{
    mod_add(r, a, b, P);
}

static void fe_sub(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS])
{
    mod_sub(r, a, b, P);
}

/* Reduce a 512-bit product modulo p (the FIPS 186 Solinas reduction). Each
 * result limb is a signed sum of product limbs; the sums are formed on 16-bit
 * halves so they fit an int32_t with a small signed carry between them. */
static void fe_reduce(uint32_t r[LIMBS], const uint32_t c[2U * LIMBS])
{
    /* 2^256 = 2^224 - 2^192 - 2^96 + 1 (mod p), as per-limb coefficients. */
    static const int8_t fold[LIMBS] = { 1, 0, 0, -1, 0, 0, -1, 1 };
    uint32_t t[LIMBS];
    int32_t carry = 0, v;
#define LOW(i) ((int32_t)(c[i] & 0xffffU))
#define HIGH(i) ((int32_t)(c[i] >> 16))
#define COLUMN(i, SUM) do { \
        v = SUM(LOW) + carry; t[i] = (uint32_t)v & 0xffffU; carry = v >> 16; \
        v = SUM(HIGH) + carry; t[i] |= (uint32_t)v << 16; carry = v >> 16; \
    } while (0)
#define SUM0(H) (H(0) + H(8) + H(9) - H(11) - H(12) - H(13) - H(14))
#define SUM1(H) (H(1) + H(9) + H(10) - H(12) - H(13) - H(14) - H(15))
#define SUM2(H) (H(2) + H(10) + H(11) - H(13) - H(14) - H(15))
#define SUM3(H) (H(3) + 2 * (H(11) + H(12)) + H(13) - H(15) - H(8) - H(9))
#define SUM4(H) (H(4) + 2 * (H(12) + H(13)) + H(14) - H(9) - H(10))
#define SUM5(H) (H(5) + 2 * (H(13) + H(14)) + H(15) - H(10) - H(11))
#define SUM6(H) (H(6) + 3 * H(14) + 2 * H(15) + H(13) - H(8) - H(9))
#define SUM7(H) (H(7) + 3 * H(15) + H(8) - H(10) - H(11) - H(12) - H(13))
    COLUMN(0, SUM0); COLUMN(1, SUM1); COLUMN(2, SUM2); COLUMN(3, SUM3);
    COLUMN(4, SUM4); COLUMN(5, SUM5); COLUMN(6, SUM6); COLUMN(7, SUM7);
#undef LOW
#undef HIGH
#undef COLUMN
#undef SUM0
#undef SUM1
#undef SUM2
#undef SUM3
#undef SUM4
#undef SUM5
#undef SUM6
#undef SUM7
    /* The value is t + carry * 2^256 with carry in [-5, 6]. Folding the top
     * back in leaves a top in {-1, 0, 1}; folding once more leaves a value
     * in [0, 2^256), and one conditional subtraction finishes. */
    for (unsigned pass = 0; pass < 2; pass++) {
        const int32_t top = carry;
        carry = 0;
        for (unsigned i = 0; i < LIMBS; i++) {
            v = (int32_t)(t[i] & 0xffffU) + top * fold[i] + carry;
            const uint32_t low = (uint32_t)v & 0xffffU;
            carry = v >> 16;
            v = (int32_t)(t[i] >> 16) + carry;
            t[i] = low | ((uint32_t)v << 16);
            carry = v >> 16;
        }
    }
    mod_reduce_once(r, t, P);
    wipe_words(t, LIMBS);
}

static void fe_mul(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS])
{
    uint32_t t[2U * LIMBS];
    ACC_DECLARE;
    for (unsigned k = 0; k < 2U * LIMBS - 1U; k++) {
        const unsigned first = k < LIMBS ? 0U : k - (LIMBS - 1U), last = k < LIMBS ? k : LIMBS - 1U;
        const uint32_t *up = a + first, *down = b + (k - first);
        for (unsigned count = last - first + 1U; count; count--) ACC_MUL(*up++, *down--);
        ACC_OUT(t[k]);
    }
    ACC_OUT(t[2U * LIMBS - 1U]);
    fe_reduce(r, t);
    wipe_words(t, 2U * LIMBS);
}

static void fe_sqr(uint32_t r[LIMBS], const uint32_t a[LIMBS])
{
    uint32_t t[2U * LIMBS];
    ACC_DECLARE;
    for (unsigned k = 0; k < 2U * LIMBS - 1U; k++) {
        /* The products a[i] * a[k - i] with i < k - i count twice. */
        uint32_t pair0 = 0, pair1 = 0, pair2 = 0, pair3 = 0;
        const unsigned first = k < LIMBS ? 0U : k - (LIMBS - 1U);
        const uint32_t *up = a + first, *down = a + (k - first);
        for (; up < down; up++, down--) PIECES_ADD_MUL(pair0, pair1, pair2, pair3, *up, *down);
        acc0 += pair0 << 1; acc1 += pair1 << 1; acc2 += pair2 << 1; acc3 += pair3 << 1;
        if ((k & 1U) == 0U) ACC_MUL(a[k >> 1], a[k >> 1]);
        ACC_OUT(t[k]);
    }
    ACC_OUT(t[2U * LIMBS - 1U]);
    fe_reduce(r, t);
    wipe_words(t, 2U * LIMBS);
}

static void fe_sqr_times(uint32_t r[LIMBS], const uint32_t a[LIMBS], unsigned count)
{
    fe_sqr(r, a);
    while (--count) fe_sqr(r, r);
}

/* r = a^(p - 2), the inverse of a (zero for a = 0). The exponent is, from the
 * top: 32 ones, 31 zeros, a one, 96 zeros, 94 ones, a zero and a one. */
static void fe_inv(uint32_t r[LIMBS], const uint32_t a[LIMBS])
{
    uint32_t x2[LIMBS], x4[LIMBS], x8[LIMBS], x16[LIMBS], x30[LIMBS], x32[LIMBS], t[LIMBS];
    fe_sqr(t, a); fe_mul(x2, t, a);                       /* xN = a^(2^N - 1) */
    fe_sqr_times(t, x2, 2); fe_mul(x4, t, x2);
    fe_sqr_times(t, x4, 4); fe_mul(x8, t, x4);
    fe_sqr_times(t, x8, 8); fe_mul(x16, t, x8);
    fe_sqr_times(t, x16, 8); fe_mul(t, t, x8);            /* 24 ones */
    fe_sqr_times(t, t, 4); fe_mul(t, t, x4);              /* 28 ones */
    fe_sqr_times(t, t, 2); fe_mul(x30, t, x2);
    fe_sqr_times(t, x30, 2); fe_mul(x32, t, x2);
    fe_sqr_times(t, x32, 32); fe_mul(t, t, a);
    fe_sqr_times(t, t, 128); fe_mul(t, t, x32);
    fe_sqr_times(t, t, 32); fe_mul(t, t, x32);
    fe_sqr_times(t, t, 30); fe_mul(t, t, x30);
    fe_sqr_times(t, t, 2); fe_mul(r, t, a);
    sshc_wipe(x2, sizeof(x2)); sshc_wipe(x4, sizeof(x4)); sshc_wipe(x8, sizeof(x8));
    sshc_wipe(x16, sizeof(x16)); sshc_wipe(x30, sizeof(x30)); sshc_wipe(x32, sizeof(x32));
    sshc_wipe(t, sizeof(t));
}

/* ---- Scalar arithmetic modulo n ----------------------------------------- */

/* Montgomery product a * b / 2^256 mod n, for a, b < n. */
static void sc_mul(uint32_t r[LIMBS], const uint32_t a[LIMBS], const uint32_t b[LIMBS])
{
    uint32_t m[LIMBS], t[LIMBS], reduced[LIMBS], zero;
    ACC_DECLARE;
    /* Product scanning: column k of a * b + m * n, where each m[k] is chosen
     * to clear the low limb of its column. */
    for (unsigned k = 0; k < LIMBS; k++) {
        for (unsigned i = 0; i <= k; i++) ACC_MUL(a[i], b[k - i]);
        for (unsigned i = 0; i < k; i++) ACC_MUL(m[i], N[k - i]);
        m[k] = (acc0 + (acc1 << 16)) * N0_INV;
        ACC_MUL(m[k], N[0]);
        ACC_OUT(zero);
    }
    (void)zero;
    for (unsigned k = LIMBS; k < 2U * LIMBS - 1U; k++) {
        for (unsigned i = k - (LIMBS - 1U); i < LIMBS; i++) {
            ACC_MUL(a[i], b[k - i]);
            ACC_MUL(m[i], N[k - i]);
        }
        ACC_OUT(t[k - LIMBS]);
    }
    ACC_OUT(t[LIMBS - 1U]);
    /* t + acc0 * 2^256 < 2n: subtract n when the top is set or t >= n. */
    const uint32_t borrow = big_sub(reduced, t, N);
    big_select(r, reduced, t, mask_nonzero(acc0) | (0U - (borrow ^ 1U)), LIMBS);
    wipe_words(m, LIMBS); wipe_words(t, LIMBS); wipe_words(reduced, LIMBS);
}

/* r = a^-1 * 2^256 mod n for a in the Montgomery domain (a = x * 2^256), by
 * Fermat: a^(n - 2) with a fixed 4-bit window. The exponent is public, so
 * indexing and skipping by its digits leaks nothing about a. */
static void sc_inv(uint32_t r[LIMBS], const uint32_t a[LIMBS])
{
    uint32_t table[15][LIMBS], acc[LIMBS];
    memcpy(table[0], a, sizeof(table[0]));
    for (unsigned i = 1; i < 15; i++) sc_mul(table[i], table[i - 1U], a);
    /* The top digit of n - 2 is 0xf. */
    memcpy(acc, table[14], sizeof(acc));
    for (int digit = 62; digit >= 0; digit--) {
        uint32_t limb = N[(unsigned)digit >> 3];
        if (digit < 8) limb -= 2U; /* n - 2: the low limb does not borrow */
        const uint32_t window = (limb >> (4U * ((unsigned)digit & 7U))) & 15U;
        for (unsigned i = 0; i < 4; i++) sc_mul(acc, acc, acc);
        if (window) sc_mul(acc, acc, table[window - 1U]);
    }
    memcpy(r, acc, sizeof(acc));
    sshc_wipe(table, sizeof(table)); sshc_wipe(acc, sizeof(acc));
}

/* Load a scalar and report, as a mask, whether it lies in [1, n - 1]. */
static uint32_t sc_load(uint32_t r[LIMBS], const uint8_t bytes[32])
{
    uint32_t t[LIMBS];
    big_load(r, bytes);
    const uint32_t below = 0U - big_sub(t, r, N);
    sshc_wipe(t, sizeof(t));
    return below & ~big_zero_mask(r);
}

/* The digest as an integer modulo n (RFC 6979 bits2int then mod n; FIPS
 * 186-4 6.4): its leftmost 256 bits, or all of it when shorter. */
static void sc_from_digest(uint32_t r[LIMBS], const uint8_t *digest, size_t size)
{
    uint8_t bytes[32];
    memset(bytes, 0, sizeof(bytes));
    if (size > sizeof(bytes)) size = sizeof(bytes);
    if (size) memcpy(bytes + sizeof(bytes) - size, digest, size);
    big_load(r, bytes);
    mod_reduce_once(r, r, N);
}

/* ---- Points -------------------------------------------------------------- */

/* r = 2p (dbl-2001-b for a = -3). Infinity stays infinity; there is no other
 * exceptional input because the curve has no point of order two. */
static void point_double(point_t *r, const point_t *p)
{
    uint32_t delta[LIMBS], gamma[LIMBS], beta[LIMBS], alpha[LIMBS], t[LIMBS];
    fe_sqr(delta, PZ(p));
    fe_sqr(gamma, PY(p));
    fe_mul(beta, PX(p), gamma);
    fe_sub(t, PX(p), delta);
    fe_add(alpha, PX(p), delta);
    fe_mul(t, t, alpha);
    fe_add(alpha, t, t);
    fe_add(alpha, alpha, t);                 /* alpha = 3 (x - delta)(x + delta) */
    fe_add(t, PY(p), PZ(p));
    fe_sqr(t, t);
    fe_sub(t, t, gamma);
    fe_sub(PZ(r), t, delta);                  /* z3 = (y + z)^2 - gamma - delta */
    fe_add(beta, beta, beta);
    fe_add(beta, beta, beta);                /* 4 beta */
    fe_sqr(t, alpha);
    fe_sub(t, t, beta);
    fe_sub(PX(r), t, beta);                   /* x3 = alpha^2 - 8 beta */
    fe_sub(t, beta, PX(r));
    fe_mul(t, t, alpha);
    fe_sqr(gamma, gamma);
    fe_add(gamma, gamma, gamma);
    fe_add(gamma, gamma, gamma);
    fe_add(gamma, gamma, gamma);             /* 8 gamma^2 */
    fe_sub(PY(r), t, gamma);                  /* y3 = alpha (4 beta - x3) - 8 gamma^2 */
    sshc_wipe(delta, sizeof(delta)); sshc_wipe(gamma, sizeof(gamma)); sshc_wipe(beta, sizeof(beta));
    sshc_wipe(alpha, sizeof(alpha)); sshc_wipe(t, sizeof(t));
}

#define ADD_SAME_X 1U /* the inputs are finite and share an affine X */
#define ADD_SAME_Y 2U /* ... and the generic formula saw equal Y terms */

/* r = p + q. With q_affine, PZ(q) must be 0 (infinity) or 1.
 *
 * Either input may be infinity; that is resolved by constant-time selection.
 * For finite inputs the result is correct unless p = +-q, which the generic
 * formula cannot express: the return value then has ADD_SAME_X set (and
 * ADD_SAME_Y when p = q). Constant-time callers arrange never to get there
 * and ignore the return value; point_add_vartime acts on it. */
static uint32_t point_add(point_t *r, const point_t *p, const point_t *q, bool q_affine)
{
    uint32_t u1[LIMBS], u2[LIMBS], s1[LIMBS], s2[LIMBS], h[LIMBS], slope[LIMBS], t[LIMBS];
    point_t out;

    fe_sqr(t, PZ(p));
    fe_mul(u2, PX(q), t);
    fe_mul(t, t, PZ(p));
    fe_mul(s2, PY(q), t);
    if (q_affine) {
        memcpy(u1, PX(p), sizeof(u1));
        memcpy(s1, PY(p), sizeof(s1));
        memcpy(PZ(&out), PZ(p), sizeof(u1));
    } else {
        fe_sqr(t, PZ(q));
        fe_mul(u1, PX(p), t);
        fe_mul(t, t, PZ(q));
        fe_mul(s1, PY(p), t);
        fe_mul(PZ(&out), PZ(p), PZ(q));
    }
    fe_sub(h, u2, u1);
    fe_sub(slope, s2, s1);
    fe_mul(PZ(&out), PZ(&out), h);                 /* z3 = z1 z2 h */
    fe_sqr(t, h);
    fe_mul(u1, u1, t);                       /* u1 h^2 */
    fe_mul(t, t, h);                         /* h^3 */
    fe_mul(s1, s1, t);                       /* s1 h^3 */
    fe_sqr(PX(&out), slope);
    fe_sub(PX(&out), PX(&out), t);
    fe_sub(PX(&out), PX(&out), u1);
    fe_sub(PX(&out), PX(&out), u1);                /* x3 = slope^2 - h^3 - 2 u1 h^2 */
    fe_sub(t, u1, PX(&out));
    fe_mul(t, t, slope);
    fe_sub(PY(&out), t, s1);                    /* y3 = slope (u1 h^2 - x3) - s1 h^3 */

    const uint32_t p_infinity = big_zero_mask(PZ(p)), q_infinity = big_zero_mask(PZ(q));
    const uint32_t finite = ~(p_infinity | q_infinity);
    const uint32_t status = finite & big_zero_mask(h) & (ADD_SAME_X | (big_zero_mask(slope) & ADD_SAME_Y));
    big_select(PX(&out), PX(p), PX(&out), q_infinity, 3U * LIMBS);
    big_select(PX(&out), PX(q), PX(&out), p_infinity, 3U * LIMBS);
    *r = out;

    sshc_wipe(u1, sizeof(u1)); sshc_wipe(u2, sizeof(u2)); sshc_wipe(s1, sizeof(s1)); sshc_wipe(s2, sizeof(s2));
    sshc_wipe(h, sizeof(h)); sshc_wipe(slope, sizeof(slope)); sshc_wipe(t, sizeof(t));
    sshc_wipe(&out, sizeof(out));
    return status;
}

/* Complete addition for public inputs (signature verification). */
static void point_add_vartime(point_t *r, const point_t *p, const point_t *q)
{
    point_t sum;
    const uint32_t status = point_add(&sum, p, q, false);
    if (status & ADD_SAME_Y) point_double(r, p);
    else if (status & ADD_SAME_X) memset(r, 0, sizeof(*r));
    else *r = sum;
}

/* Affine coordinates of a finite point; y may be NULL. */
static void point_to_affine(uint32_t x[LIMBS], uint32_t y[LIMBS], const point_t *p)
{
    uint32_t zi[LIMBS], zi2[LIMBS];
    fe_inv(zi, PZ(p));
    fe_sqr(zi2, zi);
    fe_mul(x, PX(p), zi2);
    if (y) {
        fe_mul(zi2, zi2, zi);
        fe_mul(y, PY(p), zi2);
    }
    sshc_wipe(zi, sizeof(zi)); sshc_wipe(zi2, sizeof(zi2));
}

/* r = k * G for k < n (k = 0 gives infinity), constant time.
 *
 * Comb method: bit c + 43 j of k, for j in 0..5, forms the table index of
 * column c. Processing columns from 42 down, the accumulator is A * G with
 * the bits of A at offsets 1.. inside each 43-bit block while the table entry
 * has its bits at offset 0, and A plus the entry never exceeds k < n. So the
 * two are never equal or opposite unless both are infinity, and the generic
 * addition is exact. */
static void point_mul_base(point_t *r, const uint32_t k[LIMBS])
{
    point_t entry;
    memset(r, 0, sizeof(*r));
    memset(&entry, 0, sizeof(entry));
    for (unsigned column = SSHC_P256_COMB_SPACING; column-- > 0;) {
        uint32_t index = 0;
        for (unsigned tooth = SSHC_P256_COMB_TEETH; tooth-- > 0;) {
            const unsigned bit = column + SSHC_P256_COMB_SPACING * tooth;
            index <<= 1;
            if (bit < 256U) index |= (k[bit >> 5] >> (bit & 31U)) & 1U;
        }
        memset(&entry, 0, sizeof(entry));
        for (uint32_t i = 1; i <= SSHC_P256_COMB_ENTRIES; i++) {
            const uint32_t match = ~mask_nonzero(i ^ index);
            for (unsigned w = 0; w < 2U * LIMBS; w++) entry.v[w] |= sshc_p256_comb_table[i - 1U][w] & match;
        }
        PZ(&entry)[0] = mask_nonzero(index) & 1U;
        point_double(r, r);
        point_add(r, r, &entry, true);
    }
    sshc_wipe(&entry, sizeof(entry));
}

/* r = k * (px, py) for k in [1, n - 1] and a point of order n, constant time.
 *
 * k is first replaced by k' = min(k, n - k) and the result negated to match.
 * k' is recoded into 64 signed 4-bit digits d_i in [-8, 8] (digit i is bits
 * 4i+3 .. 4i-1 of k' read as -8 b3 + 4 b2 + 2 b1 + b0 + b-1), and the loop
 * adds d_i * P from a table of 1P..8P after four doublings.
 *
 * Before digit i the accumulator is A * P with A = K - d_i, where
 * K = floor(k' / 16^i) + bit(4i - 1) <= (n + 1) / 2 and 16 divides A. The
 * generic addition fails only when A = +-d_i mod n, that is K = 2 d_i or
 * K = 0 mod n; with K that small both force A = d_i = 0, which is the
 * infinity case the addition does handle. (Without the k' step, k = n - 2
 * would add -P to -P in the last iteration.) */
static void point_mul(point_t *r, const uint32_t k[LIMBS], const uint32_t px[LIMBS], const uint32_t py[LIMBS])
{
    point_t table[8], entry;
    uint32_t scalar[LIMBS], other[LIMBS], negated[LIMBS];

    big_sub(other, N, k);
    const uint32_t flip = 0U - big_sub(scalar, other, k); /* k > n - k */
    big_select(scalar, other, k, flip, LIMBS);

    memset(&table[0], 0, sizeof(table[0]));
    memcpy(PX(&table[0]), px, LIMBS * sizeof(uint32_t));
    memcpy(PY(&table[0]), py, LIMBS * sizeof(uint32_t));
    PZ(&table[0])[0] = 1;
    point_double(&table[1], &table[0]);
    point_add(&table[2], &table[1], &table[0], true);
    point_double(&table[3], &table[1]);
    point_add(&table[4], &table[3], &table[0], true);
    point_double(&table[5], &table[2]);
    point_add(&table[6], &table[5], &table[0], true);
    point_double(&table[7], &table[3]);

    memset(r, 0, sizeof(*r));
    for (unsigned digit = 64; digit-- > 0;) {
        uint32_t window;
        if (digit == 0) {
            window = scalar[0] << 1;
        } else {
            const unsigned bit = 4U * digit - 1U, shift = bit & 31U;
            window = scalar[bit >> 5] >> shift;
            if (shift > 27U) window |= scalar[(bit >> 5) + 1U] << (32U - shift);
        }
        window &= 31U;
        const uint32_t negative = 0U - (window >> 4);
        const uint32_t magnitude = ((window ^ (negative & 31U)) + 1U) >> 1;

        memset(&entry, 0, sizeof(entry));
        for (uint32_t i = 1; i <= 8; i++) {
            const uint32_t match = ~mask_nonzero(i ^ magnitude);
            for (unsigned w = 0; w < 3U * LIMBS; w++) entry.v[w] |= table[i - 1U].v[w] & match;
        }
        fe_sub(negated, ZERO, PY(&entry));
        big_select(PY(&entry), negated, PY(&entry), negative, LIMBS);

        for (unsigned i = 0; i < 4; i++) point_double(r, r);
        point_add(r, r, &entry, false);
    }
    fe_sub(negated, ZERO, PY(r));
    big_select(PY(r), negated, PY(r), flip, LIMBS);

    sshc_wipe(table, sizeof(table)); sshc_wipe(&entry, sizeof(entry));
    sshc_wipe(scalar, sizeof(scalar)); sshc_wipe(other, sizeof(other)); sshc_wipe(negated, sizeof(negated));
}

/* Parse and validate an uncompressed point: 0x04 prefix, coordinates below
 * p, and y^2 = x^3 - 3x + b. Variable time; the point is public. */
static bool point_load(uint32_t x[LIMBS], uint32_t y[LIMBS], const uint8_t encoded[SSHC_P256_POINT_SIZE])
{
    uint32_t lhs[LIMBS], rhs[LIMBS];
    if (encoded[0] != 0x04) return false;
    big_load(x, encoded + 1);
    big_load(y, encoded + 33);
    if (!big_sub(lhs, x, P) || !big_sub(lhs, y, P)) return false;
    fe_sqr(lhs, y);
    fe_sqr(rhs, x);
    fe_mul(rhs, rhs, x);
    fe_sub(rhs, rhs, x);
    fe_sub(rhs, rhs, x);
    fe_sub(rhs, rhs, x);
    fe_add(rhs, rhs, B);
    return memcmp(lhs, rhs, sizeof(lhs)) == 0;
}

/* ---- Public interface ---------------------------------------------------- */

bool sshc_p256_public(uint8_t public_point[SSHC_P256_POINT_SIZE], const uint8_t secret[32])
{
    uint32_t k[LIMBS], x[LIMBS], y[LIMBS];
    point_t q;
    const bool valid = sc_load(k, secret) != 0U;
    memset(public_point, 0, SSHC_P256_POINT_SIZE);
    if (valid) {
        point_mul_base(&q, k);
        point_to_affine(x, y, &q);
        public_point[0] = 0x04;
        big_store(public_point + 1, x);
        big_store(public_point + 33, y);
        sshc_wipe(&q, sizeof(q));
    }
    sshc_wipe(k, sizeof(k));
    return valid;
}

bool sshc_p256_shared(uint8_t shared_x[32], const uint8_t secret[32],
                      const uint8_t peer_point[SSHC_P256_POINT_SIZE])
{
    uint32_t k[LIMBS], x[LIMBS], y[LIMBS];
    point_t q;
    bool valid = sc_load(k, secret) != 0U;
    valid = point_load(x, y, peer_point) && valid;
    memset(shared_x, 0, 32);
    if (valid) {
        point_mul(&q, k, x, y);
        point_to_affine(x, NULL, &q);
        big_store(shared_x, x);
        sshc_wipe(&q, sizeof(q));
    }
    sshc_wipe(k, sizeof(k)); sshc_wipe(x, sizeof(x)); sshc_wipe(y, sizeof(y));
    return valid;
}

/* One RFC 6979 state update: K = HMAC_K(V || separator [|| x || h]), then
 * V = HMAC_K(V). Leaves hmac keyed with the new K. */
static void nonce_update(sshc_hmac_sha256_t *hmac, uint8_t key[32], uint8_t value[32], uint8_t separator,
                         const uint8_t *secret, const uint8_t *hash)
{
    sshc_hmac_sha256_init(hmac, key, 32);
    sshc_hmac_sha256_update(hmac, value, 32);
    sshc_hmac_sha256_update(hmac, &separator, 1);
    if (secret) {
        sshc_hmac_sha256_update(hmac, secret, 32);
        sshc_hmac_sha256_update(hmac, hash, 32);
    }
    sshc_hmac_sha256_final(hmac, key);
    sshc_hmac_sha256_init(hmac, key, 32);
    sshc_hmac_sha256_update(hmac, value, 32);
    sshc_hmac_sha256_final(hmac, value);
}

bool sshc_p256_sign(uint8_t r[32], uint8_t s[32], const uint8_t secret[32],
                    const uint8_t *digest, size_t digest_size)
{
    uint32_t d[LIMBS], e[LIMBS], k[LIMBS], rx[LIMBS], t[LIMBS], sig[LIMBS];
    uint8_t key[32], value[32], hash[32];
    sshc_hmac_sha256_t hmac;
    point_t q;

    if (sc_load(d, secret) == 0U) {
        sshc_wipe(d, sizeof(d));
        memset(r, 0, 32);
        memset(s, 0, 32);
        return false;
    }
    sc_from_digest(e, digest, digest_size);
    big_store(hash, e);                      /* bits2octets(H(m)) */

    memset(key, 0x00, sizeof(key));
    memset(value, 0x01, sizeof(value));
    nonce_update(&hmac, key, value, 0x00, secret, hash);
    nonce_update(&hmac, key, value, 0x01, secret, hash);
    for (;;) {
        sshc_hmac_sha256_start(&hmac);
        sshc_hmac_sha256_update(&hmac, value, 32);
        sshc_hmac_sha256_final(&hmac, value);
        /* Rejecting a candidate reveals nothing about the one accepted. */
        if (sc_load(k, value) != 0U) {
            point_mul_base(&q, k);
            point_to_affine(rx, NULL, &q);
            mod_reduce_once(rx, rx, N);      /* r = x mod n; x < p < 2n */
            sc_mul(t, rx, N_RR);
            sc_mul(t, t, d);                 /* r d */
            mod_add(t, t, e, N);             /* e + r d */
            sc_mul(k, k, N_RR);
            sc_inv(k, k);                    /* k^-1 in the Montgomery domain */
            sc_mul(sig, k, t);               /* s = k^-1 (e + r d) */
            if ((big_zero_mask(rx) | big_zero_mask(sig)) == 0U) break;
        }
        nonce_update(&hmac, key, value, 0x00, NULL, NULL);
    }
    big_store(r, rx);
    big_store(s, sig);

    sshc_wipe(d, sizeof(d)); sshc_wipe(e, sizeof(e)); sshc_wipe(k, sizeof(k)); sshc_wipe(rx, sizeof(rx));
    sshc_wipe(t, sizeof(t)); sshc_wipe(sig, sizeof(sig));
    sshc_wipe(key, sizeof(key)); sshc_wipe(value, sizeof(value)); sshc_wipe(hash, sizeof(hash));
    sshc_wipe(&hmac, sizeof(hmac)); sshc_wipe(&q, sizeof(q));
    return true;
}

bool sshc_p256_verify(const uint8_t r[32], const uint8_t s[32],
                      const uint8_t public_point[SSHC_P256_POINT_SIZE],
                      const uint8_t *digest, size_t digest_size)
{
    uint32_t rr[LIMBS], w[LIMBS], u1[LIMBS], u2[LIMBS], x[LIMBS], y[LIMBS];
    point_t a, b;

    if (sc_load(rr, r) == 0U || sc_load(w, s) == 0U) return false;
    if (!point_load(x, y, public_point)) return false;
    sc_from_digest(u1, digest, digest_size);
    sc_mul(w, w, N_RR);
    sc_inv(w, w);                            /* s^-1 in the Montgomery domain */
    sc_mul(u1, u1, w);                       /* e / s */
    sc_mul(u2, rr, w);                       /* r / s, never zero */
    point_mul_base(&a, u1);
    point_mul(&b, u2, x, y);
    point_add_vartime(&a, &a, &b);
    if (big_zero_mask(PZ(&a)) != 0U) return false;
    point_to_affine(x, NULL, &a);
    mod_reduce_once(x, x, N);
    return memcmp(x, rr, sizeof(x)) == 0;
}
