// Windows: BCryptGenRandom 사용
#pragma comment(lib, "bcrypt.lib")

#include "project_aes_ctr.h"

#include <stddef.h>  
#include <string.h>   
#include <stdio.h>    
#include <stdlib.h>   

// Windows 헤더 포함
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

// --- AES 내부 함수 ---

// AES표준의 S-box (256바이트 테이블)
static const byte sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

// AES표준의 역 S-box
static const byte inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

// Rcon
static const word RCON[14] = {
    0x01000000, 0x02000000, 0x04000000, 0x08000000,
    0x10000000, 0x20000000, 0x40000000, 0x80000000,
    0x1b000000, 0x36000000, 0x6c000000, 0xd8000000,
    0xab000000, 0x4d000000
};

// 8x32 테이블 선언 (각 테이블은 256개의 32비트 워드)
static word T0[256], T1[256], T2[256], T3[256];  // 암호화용
static word T4[256], T5[256], T6[256], T7[256];  // 복호화용

// GF(2^8)에서 x*2 연산 함수 (테이블 생성용)
static byte xtime(byte x) {
    return (x << 1) ^ ((x >> 7) ? 0x1b : 0x00);
}

// GF(2^8) 필드에서의 곱셈 함수 (테이블 생성용)
static byte gmul(byte a, byte b) {
    byte p = 0;
    byte counter;
    for (counter = 0; counter < 8; counter++) {
        if ((b & 1) != 0) {
            p ^= a;
        }
        byte hi_bit_set = (a & 0x80);
        a <<= 1;
        if (hi_bit_set != 0) {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    return p;
}

// 8x32 테이블 생성 함수
static void generate_tables(void) {
    static int tables_initialized = 0;
    if (tables_initialized) return;

    for (int i = 0; i < 256; i++) {
        byte s = sbox[i];
        byte s2 = xtime(s);
        byte s3 = s2 ^ s;

        // 암호화용 테이블 (T0, T1, T2, T3)
        T0[i] = ((word)s2 << 24) | ((word)s << 16) | ((word)s << 8) | (word)s3;
        T1[i] = ((word)s3 << 24) | ((word)s2 << 16) | ((word)s << 8) | (word)s;
        T2[i] = ((word)s << 24) | ((word)s3 << 16) | ((word)s2 << 8) | (word)s;
        T3[i] = ((word)s << 24) | ((word)s << 16) | ((word)s3 << 8) | (word)s2;

        // 복호화용 테이블 (T4, T5, T6, T7)
        byte s9 = gmul(s, 0x09);
        byte s11 = gmul(s, 0x0b);
        byte s13 = gmul(s, 0x0d);
        byte s14 = gmul(s, 0x0e);

        T4[i] = ((word)s14 << 24) | ((word)s9 << 16) | ((word)s13 << 8) | (word)s11;
        T5[i] = ((word)s11 << 24) | ((word)s14 << 16) | ((word)s9 << 8) | (word)s13;
        T6[i] = ((word)s13 << 24) | ((word)s11 << 16) | ((word)s14 << 8) | (word)s9;
        T7[i] = ((word)s9 << 24) | ((word)s13 << 16) | ((word)s11 << 8) | (word)s14;
    }

    tables_initialized = 1;
}

// --- 내부 AES 함수 정의 (static) ---

// SubBytes
static void aes_subbytes(byte state[4][4]) {
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 4; col++) {
            state[row][col] = sbox[state[row][col]];
        }
    }
}

// 역 SubBytes
static void aes_inv_subbytes(byte state[4][4]) {
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 4; col++) {
            state[row][col] = inv_sbox[state[row][col]];
        }
    }
}

// ShiftRows
static void aes_shiftrows(byte state[4][4]) {
    byte temp;
    temp = state[1][0];
    state[1][0] = state[1][1];
    state[1][1] = state[1][2];
    state[1][2] = state[1][3];
    state[1][3] = temp;
    temp = state[2][0]; state[2][0] = state[2][2]; state[2][2] = temp;
    temp = state[2][1]; state[2][1] = state[2][3]; state[2][3] = temp;
    temp = state[3][3];
    state[3][3] = state[3][2];
    state[3][2] = state[3][1];
    state[3][1] = state[3][0];
    state[3][0] = temp;
}

// 역 ShiftRows
static void aes_inv_shiftrows(byte state[4][4]) {
    byte temp;
    temp = state[1][3];
    state[1][3] = state[1][2];
    state[1][2] = state[1][1];
    state[1][1] = state[1][0];
    state[1][0] = temp;
    temp = state[2][0]; state[2][0] = state[2][2]; state[2][2] = temp;
    temp = state[2][1]; state[2][1] = state[2][3]; state[2][3] = temp;
    temp = state[3][0];
    state[3][0] = state[3][1];
    state[3][1] = state[3][2];
    state[3][2] = state[3][3];
    state[3][3] = temp;
}

// 역 MixColumns
static void aes_inv_mixcolumns(byte state[4][4]) {
    for (int col = 0; col < 4; col++) {
        byte a0 = state[0][col];
        byte a1 = state[1][col];
        byte a2 = state[2][col];
        byte a3 = state[3][col];
        // 역 MixColumns 행렬 곱셈(gmul 사용)
        state[0][col] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09);
        state[1][col] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d);
        state[2][col] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b);
        state[3][col] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e);
    }
}

// AddRoundKey
static void aes_addroundkey(const word* w, byte state[4][4], int round) {
    for (int col = 0; col < 4; col++) {
        // 라운드 키가 w[round*4 + col]에 저장
        word k = w[round * 4 + col];
        state[0][col] ^= (byte)(k >> 24);
        state[1][col] ^= (byte)(k >> 16);
        state[2][col] ^= (byte)(k >> 8);
        state[3][col] ^= (byte)k;
    }
}

// RotWord
static word RotWord(word w) {
    return (w << 8) | (w >> 24);
}

// SubWord
static word SubWord(word w) {
    return (sbox[(w >> 24) & 0xFF] << 24) |
        (sbox[(w >> 16) & 0xFF] << 16) |
        (sbox[(w >> 8) & 0xFF] << 8) |
        (sbox[w & 0xFF]);
}

// 카운터 블록 구성 (nonce 8바이트 + counter 8바이트)
static void construct_counter_block(byte counter_block[AES_BLOCK_SIZE], const byte* nonce, uint64_t counter) {
    // 앞 8바이트 = nonce
    memcpy(counter_block, nonce, 8);
    // 뒤 8바이트 = counter (little endian으로 처리되어 있으므로 그대로 사용)
    // 리틀 엔디안 uint64_t를 바이트 배열로 변환할 때, 인덱스 0부터 7까지 순서대로 8바이트를 저장하는 방식으로 작성 (Little Endian)
    for (int i = 0; i < 8; i++) {
        counter_block[8 + i] = (byte)((counter >> (8 * i)) & 0xFF);
    }
}

// --- 공개 API 함수들 ---

// 키 확장 함수 정의
int aes_keyexpansion(const byte* key, word* w, size_t key_len) {
    int Nk = (int)key_len / 4;            // 키 길이(워드 단위)
    int Nr;                               // 라운드 수
    if (Nk == AES_NK_128) Nr = AES_NR_128;
    else if (Nk == AES_NK_192) Nr = AES_NR_192;
    else if (Nk == AES_NK_256) Nr = AES_NR_256;
    else {
        fprintf(stderr, "Unsupported key length: %zu bytes (Nk=%d). Must be 16, 24, or 32 bytes.\n", key_len, Nk);
        return -1;
    }

    // 처음 Nk개의 원래 키를 복사 저장 (Big Endian으로 저장)
    for (int i = 0; i < Nk; i++) {
        w[i] = ((word)key[4 * i] << 24) | ((word)key[4 * i + 1] << 16) |
            ((word)key[4 * i + 2] << 8) | (word)key[4 * i + 3];
    }

    // 나머지 라운드 키 생성
    for (int i = Nk; i < 4 * (Nr + 1); i++) {
        word temp = w[i - 1];
        if (i % Nk == 0) {
            // RotWord -> SubWord -> RCON XOR
            temp = SubWord(RotWord(temp)) ^ RCON[(i / Nk) - 1];
        }
        else if (Nk > 6 && (i % Nk == 4)) {
            // AES-256 경우: 4번째 워드-1 위치에서 SubWord 추가 처리
            temp = SubWord(temp);
        }
        w[i] = w[i - Nk] ^ temp;
    }
    return Nr;
}

// 블록 암호화 함수
void aes_encrypt(byte input[AES_BLOCK_SIZE], byte output[AES_BLOCK_SIZE], const word* w, int Nr) {
    // 테이블 초기화
    generate_tables();

    word s0, s1, s2, s3, t0, t1, t2, t3;

    // 입력을 워드로 변환 (Big Endian)
    s0 = ((word)input[0] << 24) | ((word)input[1] << 16) | ((word)input[2] << 8) | (word)input[3];
    s1 = ((word)input[4] << 24) | ((word)input[5] << 16) | ((word)input[6] << 8) | (word)input[7];
    s2 = ((word)input[8] << 24) | ((word)input[9] << 16) | ((word)input[10] << 8) | (word)input[11];
    s3 = ((word)input[12] << 24) | ((word)input[13] << 16) | ((word)input[14] << 8) | (word)input[15];

    // 초기 AddRoundKey
    s0 ^= w[0];
    s1 ^= w[1];
    s2 ^= w[2];
    s3 ^= w[3];

    // Nr-1 라운드 반복 (테이블 기반)
    for (int round = 1; round < Nr; round++) {
        t0 = T0[(s0 >> 24) & 0xff] ^ T1[(s1 >> 16) & 0xff] ^ T2[(s2 >> 8) & 0xff] ^ T3[s3 & 0xff] ^ w[round * 4];
        t1 = T0[(s1 >> 24) & 0xff] ^ T1[(s2 >> 16) & 0xff] ^ T2[(s3 >> 8) & 0xff] ^ T3[s0 & 0xff] ^ w[round * 4 + 1];
        t2 = T0[(s2 >> 24) & 0xff] ^ T1[(s3 >> 16) & 0xff] ^ T2[(s0 >> 8) & 0xff] ^ T3[s1 & 0xff] ^ w[round * 4 + 2];
        t3 = T0[(s3 >> 24) & 0xff] ^ T1[(s0 >> 16) & 0xff] ^ T2[(s1 >> 8) & 0xff] ^ T3[s2 & 0xff] ^ w[round * 4 + 3];
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    // 마지막 라운드 (MixColumns 제외, S-box만 사용)
    t0 = ((word)sbox[(s0 >> 24) & 0xff] << 24) | ((word)sbox[(s1 >> 16) & 0xff] << 16) |
        ((word)sbox[(s2 >> 8) & 0xff] << 8) | (word)sbox[s3 & 0xff];
    t1 = ((word)sbox[(s1 >> 24) & 0xff] << 24) | ((word)sbox[(s2 >> 16) & 0xff] << 16) |
        ((word)sbox[(s3 >> 8) & 0xff] << 8) | (word)sbox[s0 & 0xff];
    t2 = ((word)sbox[(s2 >> 24) & 0xff] << 24) | ((word)sbox[(s3 >> 16) & 0xff] << 16) |
        ((word)sbox[(s0 >> 8) & 0xff] << 8) | (word)sbox[s1 & 0xff];
    t3 = ((word)sbox[(s3 >> 24) & 0xff] << 24) | ((word)sbox[(s0 >> 16) & 0xff] << 16) |
        ((word)sbox[(s1 >> 8) & 0xff] << 8) | (word)sbox[s2 & 0xff];

    s0 = t0 ^ w[Nr * 4];
    s1 = t1 ^ w[Nr * 4 + 1];
    s2 = t2 ^ w[Nr * 4 + 2];
    s3 = t3 ^ w[Nr * 4 + 3];

    // 워드를 바이트 배열로 변환 (Big Endian)
    output[0] = (byte)(s0 >> 24);
    output[1] = (byte)(s0 >> 16);
    output[2] = (byte)(s0 >> 8);
    output[3] = (byte)s0;
    output[4] = (byte)(s1 >> 24);
    output[5] = (byte)(s1 >> 16);
    output[6] = (byte)(s1 >> 8);
    output[7] = (byte)s1;
    output[8] = (byte)(s2 >> 24);
    output[9] = (byte)(s2 >> 16);
    output[10] = (byte)(s2 >> 8);
    output[11] = (byte)s2;
    output[12] = (byte)(s3 >> 24);
    output[13] = (byte)(s3 >> 16);
    output[14] = (byte)(s3 >> 8);
    output[15] = (byte)s3;
}

// AES 블록 복호화 함수
void aes_decrypt(byte input[AES_BLOCK_SIZE], byte output[AES_BLOCK_SIZE], const word* w, int Nr) {
    byte state[4][4];
    // 바이트 배열 -> 4x4 행렬 (열 우선) 변환
    for (int i = 0; i < AES_BLOCK_SIZE; i++) state[i % 4][i / 4] = input[i];

    // 0. 초기 AddRoundKey (마지막 라운드 키 사용)
    aes_addroundkey(w, state, Nr);

    // 1. Nr-1 번의 역 라운드 반복
    for (int round = Nr - 1; round >= 1; round--) {
        aes_inv_shiftrows(state);
        aes_inv_subbytes(state);
        aes_addroundkey(w, state, round); // 라운드 키 순서가 암호화와 반대
        aes_inv_mixcolumns(state);
    }

    // 2. 마지막 역 라운드 (InvMixColumns 제외)
    aes_inv_shiftrows(state);
    aes_inv_subbytes(state);
    aes_addroundkey(w, state, 0); // 초기 키(0번째 키) 사용

    // 3. 4x4 행렬 -> 바이트 배열 변환
    for (int i = 0; i < AES_BLOCK_SIZE; i++) output[i] = state[i % 4][i / 4];
}

// CTR 모드 구현 (암호화와 복호화가 동일)
void AES_CTR(const byte* input, byte* output, size_t length,
    const byte* key, const byte* nonce, size_t key_len) {
    word round_keys[60];
    byte counter_block[AES_BLOCK_SIZE];
    byte keystream[AES_BLOCK_SIZE];
    uint64_t counter = 0;

    // 키 확장
    int Nr = aes_keyexpansion(key, round_keys, key_len);
    if (Nr < 0) return; // 유효하지 않은 키 길이

    size_t block_count = (length + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE;
    for (size_t i = 0; i < block_count; i++) {
        size_t offset = i * AES_BLOCK_SIZE;
        size_t block_len = (length - offset >= AES_BLOCK_SIZE) ? AES_BLOCK_SIZE : (length - offset);

        // 1. 카운터 블록 구성 (Nonce + Counter)
        construct_counter_block(counter_block, nonce, counter);

        // 2. 카운터 블록 암호화 -> 키스트림 생성
        aes_encrypt(counter_block, keystream, round_keys, Nr);

        // 3. 키스트림과 평/암호문 XOR
        for (size_t j = 0; j < block_len; j++) {
            output[offset + j] = input[offset + j] ^ keystream[j];
        }
        counter++;
    }
}

// ECB 모드 구현 (암호화/복호화 구분)
void AES_ECB(const byte* input, byte* output, size_t length,
    const byte* key, size_t key_len, int encrypt) {
    word round_keys[60];

    // 키 확장
    int Nr = aes_keyexpansion(key, round_keys, key_len);
    if (Nr < 0) return; // 유효하지 않은 키 길이

    // 16바이트 블록 단위로 암호화/복호화
    size_t block_count = length / AES_BLOCK_SIZE;
    for (size_t i = 0; i < block_count; i++) {
        size_t offset = i * AES_BLOCK_SIZE;
        if (encrypt) {
            aes_encrypt((byte*)(input + offset), output + offset, round_keys, Nr);
        }
        else {
            aes_decrypt((byte*)(input + offset), output + offset, round_keys, Nr);
        }
    }

    // 나머지 데이터가 16바이트 미만인 경우 (패딩 처리 그대로 복사)
    size_t remaining = length % AES_BLOCK_SIZE;
    if (remaining > 0) {
        memcpy(output + block_count * AES_BLOCK_SIZE, input + block_count * AES_BLOCK_SIZE, remaining);
    }
}

// CBC 모드 구현 (암호화/복호화 구분)
void AES_CBC(const byte* input, byte* output, size_t length,
    const byte* key, const byte* iv, size_t key_len, int encrypt) {
    word round_keys[60];
    byte block[AES_BLOCK_SIZE];
    byte prev_block[AES_BLOCK_SIZE];
    byte current_block[AES_BLOCK_SIZE];

    // 키 확장
    int Nr = aes_keyexpansion(key, round_keys, key_len);
    if (Nr < 0) return; // 유효하지 않은 키 길이

    // IV를 이전 블록으로 초기화
    memcpy(prev_block, iv, AES_BLOCK_SIZE);

    size_t block_count = length / AES_BLOCK_SIZE;

    if (encrypt) {
        // 암호화: 순방향 처리
        for (size_t i = 0; i < block_count; i++) {
            size_t offset = i * AES_BLOCK_SIZE;

            // 평문과 이전 암호문을 XOR
            for (int j = 0; j < AES_BLOCK_SIZE; j++) {
                block[j] = input[offset + j] ^ prev_block[j];
            }

            // AES 암호화
            aes_encrypt(block, output + offset, round_keys, Nr);

            // 현재 암호문을 다음 블록의 이전 블록으로 저장
            memcpy(prev_block, output + offset, AES_BLOCK_SIZE);
        }
    }
    else {
        // 복호화: 역방향 처리
        for (size_t i = 0; i < block_count; i++) {
            size_t offset = i * AES_BLOCK_SIZE;

            // 현재 암호문을 별도 저장 (복호화 후 필요)
            memcpy(current_block, input + offset, AES_BLOCK_SIZE);

            // AES 복호화
            aes_decrypt((byte*)(input + offset), block, round_keys, Nr);

            // 복호화된 결과와 이전 암호문을 XOR
            for (int j = 0; j < AES_BLOCK_SIZE; j++) {
                output[offset + j] = block[j] ^ prev_block[j];
            }

            // 현재 암호문을 다음 블록의 이전 블록으로 저장
            memcpy(prev_block, current_block, AES_BLOCK_SIZE);
        }
    }

    // 나머지 데이터가 16바이트 미만인 경우 (패딩 처리 그대로 복사)
    size_t remaining = length % AES_BLOCK_SIZE;
    if (remaining > 0) {
        memcpy(output + block_count * AES_BLOCK_SIZE, input + block_count * AES_BLOCK_SIZE, remaining);
    }
}

// --- SHA-256 구현 ---

// SHA-256 상수 (처음 64개 소수의 세제곱근의 소수 부분)
static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

// SHA-256 비트 회전 매크로
#define SHA_ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define SHA_CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define SHA_MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA_EP0(x) (SHA_ROTRIGHT(x,2) ^ SHA_ROTRIGHT(x,13) ^ SHA_ROTRIGHT(x,22))
#define SHA_EP1(x) (SHA_ROTRIGHT(x,6) ^ SHA_ROTRIGHT(x,11) ^ SHA_ROTRIGHT(x,25))
#define SHA_SIG0(x) (SHA_ROTRIGHT(x,7) ^ SHA_ROTRIGHT(x,18) ^ ((x) >> 3))
#define SHA_SIG1(x) (SHA_ROTRIGHT(x,17) ^ SHA_ROTRIGHT(x,19) ^ ((x) >> 10))

// SHA-256 변환 함수
static void sha256_transform(SHA256_CTX* ctx, const byte data[])
{
    uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];

    // 메시지 스케줄 생성
    for (i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | (data[j + 3]);
    for (; i < 64; ++i)
        m[i] = SHA_SIG1(m[i - 2]) + m[i - 7] + SHA_SIG0(m[i - 15]) + m[i - 16];

    // 작업 변수 초기화
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    // 64번의 변환 함수
    for (i = 0; i < 64; ++i) {
        t1 = h + SHA_EP1(e) + SHA_CH(e, f, g) + sha256_k[i] + m[i];
        t2 = SHA_EP0(a) + SHA_MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    // 추가 해시 값 계산
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

// SHA-256 초기화
void sha256_init(SHA256_CTX* ctx)
{
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

// SHA-256 데이터 업데이트
void sha256_update(SHA256_CTX* ctx, const byte data[], size_t len)
{
    uint32_t i;

    for (i = 0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

// SHA-256 최종 해시 계산
void sha256_final(SHA256_CTX* ctx, byte hash[])
{
    uint32_t i;

    i = ctx->datalen;

    // 패딩
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56)
            ctx->data[i++] = 0x00;
    }
    else {
        ctx->data[i++] = 0x80;
        while (i < 64)
            ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += ctx->datalen * 8;
    ctx->data[63] = ctx->bitlen;
    ctx->data[62] = ctx->bitlen >> 8;
    ctx->data[61] = ctx->bitlen >> 16;
    ctx->data[60] = ctx->bitlen >> 24;
    ctx->data[59] = ctx->bitlen >> 32;
    ctx->data[58] = ctx->bitlen >> 40;
    ctx->data[57] = ctx->bitlen >> 48;
    ctx->data[56] = ctx->bitlen >> 56;
    sha256_transform(ctx, ctx->data);


    for (i = 0; i < 4; ++i) {
        hash[i] = (ctx->state[0] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 4] = (ctx->state[1] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 8] = (ctx->state[2] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 12] = (ctx->state[3] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 16] = (ctx->state[4] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 20] = (ctx->state[5] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 24] = (ctx->state[6] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 28] = (ctx->state[7] >> (24 - i * 8)) & 0x000000ff;
    }
}

// 한 번에 SHA-256 해시 계산
void sha256(const byte data[], size_t len, byte hash[])
{
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, hash);
}

// --- SHA-512 구현 ---

// SHA-512 상수 (처음 80개 소수의 세제곱근의 소수 부분)
static const uint64_t sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

// SHA-512 비트 회전 매크로
#define SHA512_ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (64-(b))))
#define SHA512_CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define SHA512_MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA512_EP0(x) (SHA512_ROTRIGHT(x,28) ^ SHA512_ROTRIGHT(x,34) ^ SHA512_ROTRIGHT(x,39))
#define SHA512_EP1(x) (SHA512_ROTRIGHT(x,14) ^ SHA512_ROTRIGHT(x,18) ^ SHA512_ROTRIGHT(x,41))
#define SHA512_SIG0(x) (SHA512_ROTRIGHT(x,1) ^ SHA512_ROTRIGHT(x,8) ^ ((x) >> 7))
#define SHA512_SIG1(x) (SHA512_ROTRIGHT(x,19) ^ SHA512_ROTRIGHT(x,61) ^ ((x) >> 6))

// SHA-512 변환 함수
static void sha512_transform(SHA512_CTX* ctx, const byte data[])
{
    uint64_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[80];

    // 메시지 스케줄 생성
    for (i = 0, j = 0; i < 16; ++i, j += 8)
        m[i] = ((uint64_t)data[j] << 56) | ((uint64_t)data[j + 1] << 48) |
        ((uint64_t)data[j + 2] << 40) | ((uint64_t)data[j + 3] << 32) |
        ((uint64_t)data[j + 4] << 24) | ((uint64_t)data[j + 5] << 16) |
        ((uint64_t)data[j + 6] << 8) | (uint64_t)data[j + 7];
    for (; i < 80; ++i)
        m[i] = SHA512_SIG1(m[i - 2]) + m[i - 7] + SHA512_SIG0(m[i - 15]) + m[i - 16];

    // 작업 변수 초기화
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    // 80번의 변환 함수
    for (i = 0; i < 80; ++i) {
        t1 = h + SHA512_EP1(e) + SHA512_CH(e, f, g) + sha512_k[i] + m[i];
        t2 = SHA512_EP0(a) + SHA512_MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    // 추가 해시 값 계산
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

// SHA-512 초기화
void sha512_init(SHA512_CTX* ctx)
{
    ctx->datalen = 0;
    ctx->bitlen[0] = 0;
    ctx->bitlen[1] = 0;
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
}

// SHA-512 데이터 업데이트
void sha512_update(SHA512_CTX* ctx, const byte data[], size_t len)
{
    uint32_t i;

    for (i = 0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 128) {
            sha512_transform(ctx, ctx->data);
            // 128바이트 = 1024비트 추가
            uint64_t carry = ctx->bitlen[0];
            ctx->bitlen[0] += 1024;
            if (ctx->bitlen[0] < carry)
                ctx->bitlen[1]++;
            ctx->datalen = 0;
        }
    }
}

// SHA-512 최종 해시 출력
void sha512_final(SHA512_CTX* ctx, byte hash[])
{
    uint32_t i;

    i = ctx->datalen;

    // 패딩
    if (ctx->datalen < 112) {
        ctx->data[i++] = 0x80;
        while (i < 112)
            ctx->data[i++] = 0x00;
    }
    else {
        ctx->data[i++] = 0x80;
        while (i < 128)
            ctx->data[i++] = 0x00;
        sha512_transform(ctx, ctx->data);
        memset(ctx->data, 0, 112);
    }

    // 비트 길이 추가 (128비트, 빅엔디안)
    uint64_t bitlen_low = ctx->bitlen[0] + (ctx->datalen * 8);
    uint64_t bitlen_high = ctx->bitlen[1];
    if (bitlen_low < (ctx->datalen * 8))
        bitlen_high++;

    // 비트 길이를 빅엔디안으로 저장
    for (i = 0; i < 8; i++) {
        ctx->data[127 - i] = (byte)(bitlen_low & 0xff);
        bitlen_low >>= 8;
    }
    for (i = 0; i < 8; i++) {
        ctx->data[119 - i] = (byte)(bitlen_high & 0xff);
        bitlen_high >>= 8;
    }
    sha512_transform(ctx, ctx->data);

    // 해시 출력 (빅엔디안)
    for (i = 0; i < 8; ++i) {
        hash[i] = (ctx->state[0] >> (56 - i * 8)) & 0x00000000000000ffULL;
        hash[i + 8] = (ctx->state[1] >> (56 - i * 8)) & 0x00000000000000ffULL;
        hash[i + 16] = (ctx->state[2] >> (56 - i * 8)) & 0x00000000000000ffULL;
        hash[i + 24] = (ctx->state[3] >> (56 - i * 8)) & 0x00000000000000ffULL;
        hash[i + 32] = (ctx->state[4] >> (56 - i * 8)) & 0x00000000000000ffULL;
        hash[i + 40] = (ctx->state[5] >> (56 - i * 8)) & 0x00000000000000ffULL;
        hash[i + 48] = (ctx->state[6] >> (56 - i * 8)) & 0x00000000000000ffULL;
        hash[i + 56] = (ctx->state[7] >> (56 - i * 8)) & 0x00000000000000ffULL;
    }
}

// 한 번에 SHA-512 해시 계산
void sha512(const byte data[], size_t len, byte hash[])
{
    SHA512_CTX ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, data, len);
    sha512_final(&ctx, hash);
}

// 보안 키 생성 함수 정의
int generate_secure_key(byte* key, size_t key_len) {
#ifdef _WIN32
    // Windows: BCryptGenRandom 사용
    NTSTATUS status = BCryptGenRandom(NULL, key, (ULONG)key_len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status)) {
        fprintf(stderr, "BCryptGenRandom failed with status: 0x%x\n", (unsigned int)status);
        return -1;
    }
#else
    // Linux, macOS 등 Unix 계열: /dev/urandom 사용
    FILE* fp = fopen("/dev/urandom", "rb");
    if (!fp) {
        perror("Failed to open /dev/urandom");
        return -1;
    }
    if (fread(key, 1, key_len, fp) != key_len) {
        fprintf(stderr, "Failed to read %zu bytes from /dev/urandom\n", key_len);
        fclose(fp);
        return -1;
    }
    fclose(fp);
#endif
    return 0;
}