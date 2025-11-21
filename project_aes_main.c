#include <stdio.h>    
#include <stdlib.h>   
#include <string.h>   
#include <ctype.h>    
#include "project_aes_ctr.h" 
#include <stdint.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#endif

// --- �Լ� ������Ÿ�� ���� ---
void setup_console();
void print_hex(const byte* data, size_t len);
char* read_dynamic_line(const char* prompt);
byte* hex_string_to_bytes(const char* hex_str, size_t* out_len);
void test_ecb(size_t key_len, int operation, int sha_algorithm);
void test_cbc(size_t key_len, int operation, int sha_algorithm);
void test_ctr(size_t key_len, int operation, int sha_algorithm);


void setup_console() {
#ifdef _WIN32
    SetConsoleOutputCP(949);
    SetConsoleCP(949);
#endif
}


byte* hex_string_to_bytes(const char* hex_str, size_t* out_len) {
    size_t len = strlen(hex_str);
    size_t hex_chars = 0;
    for (size_t i = 0; i < len; ++i) {
        if (!isspace(hex_str[i])) hex_chars++;
    }

    if (hex_chars % 2 != 0) {
        fprintf(stderr, "Error: Hex string must have even length.\n");
        return NULL;
    }

    *out_len = hex_chars / 2;
    byte* bytes = (byte*)malloc(*out_len);
    if (bytes == NULL) {
        fprintf(stderr, "Memory allocation failed\n");
        return NULL;
    }

    size_t byte_idx = 0;
    for (size_t i = 0; i < len && byte_idx < *out_len; ) {
        while (i < len && isspace(hex_str[i])) i++;
        if (i >= len) break;
#ifdef _WIN32
        sscanf_s(&hex_str[i], "%2hhx", &bytes[byte_idx++]);
#else
        sscanf(&hex_str[i], "%2hhx", &bytes[byte_idx++]);
#endif
        i += 2;
    }
    return bytes;
}

// ��� �Լ�
void print_hex(const byte* data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02X ", data[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    if (len % 16 != 0) printf("\n");
}


char* read_dynamic_line(const char* prompt) {
    size_t capacity = 128;
    char* buffer = (char*)malloc(capacity);
    if (buffer == NULL) return NULL;

    size_t len = 0;
    int c;

    // �Է� ���� ����
    printf("%s", prompt);
    fflush(stdout);  // 프롬프트 즉시 출력

    // 버퍼에 남아있는 개행 문자 건너뛰기
    c = fgetc(stdin);
    if (c == '\n') {
        // 개행이면 무시하고 다음 입력 대기
        c = fgetc(stdin);
    }

    // 입력 읽기
    while (c != '\n' && c != EOF) {
        if (len + 1 >= capacity) {
            capacity *= 2;
            char* new_buffer = (char*)realloc(buffer, capacity);
            if (new_buffer == NULL) {
                free(buffer);
                return NULL;
            }
            buffer = new_buffer;
        }
        buffer[len++] = (char)c;
        c = fgetc(stdin);
    }
    buffer[len] = '\0';
    return buffer;
}

// SHA-256 �׽�Ʈ �Լ� (�⺻ ����)

// ECB ��� �׽�Ʈ �Լ�
void test_ecb(size_t key_len, int operation, int sha_algorithm) {
    printf("\n========== AES-ECB Mode Test (AES-%zu) ==========\n\n", key_len * 8);
    byte* key = malloc(key_len);
    if (!key) { fprintf(stderr, "Memory allocation failed\n"); return; }

    // ���� Ű ����
    if (generate_secure_key(key, key_len) != 0) {
        fprintf(stderr, "Failed to generate secure key\n");
        free(key);
        return;
    }
    printf("Generated Key:\n"); print_hex(key, key_len); printf("\n");

    if (operation == 1) { // Encryption
        char* plaintext_input = read_dynamic_line("Enter plaintext: ");
        if (!plaintext_input) { free(key); return; }

        size_t len = strlen(plaintext_input);
        size_t padded_len = ((len + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE) * AES_BLOCK_SIZE;
        byte* padded_pt = malloc(padded_len);
        memcpy(padded_pt, plaintext_input, len);
        // PKCS 패딩 추가: 패딩 길이만큼 패딩 값으로 채움
        byte pad_value = (byte)(padded_len - len);
        for (size_t i = len; i < padded_len; i++) {
            padded_pt[i] = pad_value;
        }

        byte* ciphertext = malloc(padded_len);

        printf("Plaintext: %s\n", plaintext_input);
        AES_ECB(padded_pt, ciphertext, padded_len, key, key_len, 1);

        printf("Ciphertext (HEX):\n"); print_hex(ciphertext, padded_len);

        // SHA 해시 계산 및 출력 (원본 plaintext에 대한 SHA)
        if (sha_algorithm == 1) {
            byte hash[32];
            sha256((byte*)plaintext_input, len, hash);
            printf("SHA-256 Hash of Plaintext (HEX):\n");
            print_hex(hash, 32);
        }
        else if (sha_algorithm == 2) {
            byte hash[64];
            sha512((byte*)plaintext_input, len, hash);
            printf("SHA-512 Hash of Plaintext (HEX):\n");
            print_hex(hash, 64);
        }

        free(plaintext_input); free(padded_pt); free(ciphertext);
    }
    else { // Decryption
        // 복호화: 키를 사용자로부터 입력받기
        char* key_hex = read_dynamic_line("Enter key (HEX): ");
        if (!key_hex) { free(key); return; }

        size_t key_hex_len;
        byte* key_bytes = hex_string_to_bytes(key_hex, &key_hex_len);
        if (!key_bytes || key_hex_len != key_len) {
            fprintf(stderr, "Invalid key length. Expected %zu bytes.\n", key_len);
            free(key); free(key_hex);
            if (key_bytes) free(key_bytes);
            return;
        }
        memcpy(key, key_bytes, key_len);
        free(key_hex); free(key_bytes);
        printf("Using Key:\n"); print_hex(key, key_len); printf("\n");

        char* hex_input = read_dynamic_line("Enter ciphertext (HEX): ");
        if (!hex_input) { free(key); return; }

        size_t cipher_len;
        byte* ciphertext = hex_string_to_bytes(hex_input, &cipher_len);
        if (!ciphertext) { free(key); free(hex_input); return; }

        byte* decrypted = malloc(cipher_len + 1);

        AES_ECB(ciphertext, decrypted, cipher_len, key, key_len, 0);

        // 패딩 제거 (PKCS 패딩: 마지막 바이트가 패딩 길이)
        size_t actual_len = cipher_len;
        if (cipher_len > 0 && (cipher_len % AES_BLOCK_SIZE) == 0) {
            byte pad_len = decrypted[cipher_len - 1];
            if (pad_len > 0 && pad_len <= AES_BLOCK_SIZE) {
                // 패딩 길이 검증: 마지막 pad_len 바이트가 모두 pad_len 값인지 확인
                int valid_padding = 1;
                size_t pad_start = cipher_len - pad_len;
                for (size_t i = pad_start; i < cipher_len; i++) {
                    if (decrypted[i] != pad_len) {
                        valid_padding = 0;
                        break;
                    }
                }
                if (valid_padding) {
                    actual_len = pad_start;
                }
            }
        }
        decrypted[actual_len] = '\0';

        printf("Decrypted text: %s\n", decrypted);

        // SHA 해시 계산 및 출력 (패딩 제거된 실제 데이터에 대한 SHA)
        if (sha_algorithm == 1) {
            byte hash[32];
            sha256(decrypted, actual_len, hash);
            printf("SHA-256 Hash of Decrypted text (HEX):\n");
            print_hex(hash, 32);
        }
        else if (sha_algorithm == 2) {
            byte hash[64];
            sha512(decrypted, actual_len, hash);
            printf("SHA-512 Hash of Decrypted text (HEX):\n");
            print_hex(hash, 64);
        }

        free(hex_input); free(ciphertext); free(decrypted);
    }
    free(key);
}

// CBC ��� �׽�Ʈ �Լ� 
void test_cbc(size_t key_len, int operation, int sha_algorithm) {
    printf("\n========== AES-CBC Mode Test (AES-%zu) ==========\n\n", key_len * 8);
    byte* key = malloc(key_len);
    byte iv[16];
    if (!key) { fprintf(stderr, "Memory allocation failed\n"); return; }

    // ���� Ű ����
    if (generate_secure_key(key, key_len) != 0) {
        fprintf(stderr, "Failed to generate secure key\n");
        free(key);
        return;
    }
    // ���� IV ����
    if (generate_secure_key(iv, 16) != 0) {
        fprintf(stderr, "Failed to generate secure IV\n");
        free(key);
        return;
    }
    printf("Generated Key:\n"); print_hex(key, key_len);
    printf("Generated IV:\n"); print_hex(iv, 16); printf("\n");

    if (operation == 1) { // Encryption
        char* plaintext_input = read_dynamic_line("Enter plaintext: ");
        if (!plaintext_input) { free(key); return; }

        size_t len = strlen(plaintext_input);
        size_t padded_len = ((len + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE) * AES_BLOCK_SIZE;
        byte* padded_pt = malloc(padded_len);
        memcpy(padded_pt, plaintext_input, len);
        // PKCS 패딩 추가: 패딩 길이만큼 패딩 값으로 채움
        byte pad_value = (byte)(padded_len - len);
        for (size_t i = len; i < padded_len; i++) {
            padded_pt[i] = pad_value;
        }
        byte* ciphertext = malloc(padded_len);

        printf("Plaintext: %s\n", plaintext_input);
        AES_CBC(padded_pt, ciphertext, padded_len, key, iv, key_len, 1); // Encryption function call

        printf("Ciphertext (HEX):\n"); print_hex(ciphertext, padded_len);

        // SHA 해시 계산 및 출력 (원본 plaintext에 대한 SHA)
        if (sha_algorithm == 1) {
            byte hash[32];
            sha256((byte*)plaintext_input, len, hash);
            printf("SHA-256 Hash of Plaintext (HEX):\n");
            print_hex(hash, 32);
        }
        else if (sha_algorithm == 2) {
            byte hash[64];
            sha512((byte*)plaintext_input, len, hash);
            printf("SHA-512 Hash of Plaintext (HEX):\n");
            print_hex(hash, 64);
        }

        free(plaintext_input); free(padded_pt); free(ciphertext);
    }
    else { // Decryption
        // 복호화: 키와 IV를 사용자로부터 입력받기
        char* key_hex = read_dynamic_line("Enter key (HEX): ");
        if (!key_hex) { free(key); return; }

        size_t key_hex_len;
        byte* key_bytes = hex_string_to_bytes(key_hex, &key_hex_len);
        if (!key_bytes || key_hex_len != key_len) {
            fprintf(stderr, "Invalid key length. Expected %zu bytes.\n", key_len);
            free(key); free(key_hex);
            if (key_bytes) free(key_bytes);
            return;
        }
        memcpy(key, key_bytes, key_len);
        free(key_hex); free(key_bytes);
        printf("Using Key:\n"); print_hex(key, key_len); printf("\n");

        char* iv_hex = read_dynamic_line("Enter IV (HEX): ");
        if (!iv_hex) { free(key); return; }

        size_t iv_hex_len;
        byte* iv_bytes = hex_string_to_bytes(iv_hex, &iv_hex_len);
        if (!iv_bytes || iv_hex_len != 16) {
            fprintf(stderr, "Invalid IV length. Expected 16 bytes.\n");
            free(key); free(iv_hex);
            if (iv_bytes) free(iv_bytes);
            return;
        }
        memcpy(iv, iv_bytes, 16);
        free(iv_hex); free(iv_bytes);
        printf("Using IV:\n"); print_hex(iv, 16); printf("\n");

        char* hex_input = read_dynamic_line("Enter ciphertext (HEX): ");
        if (!hex_input) { free(key); return; }

        size_t cipher_len;
        byte* ciphertext = hex_string_to_bytes(hex_input, &cipher_len);
        if (!ciphertext) { free(key); free(hex_input); return; }

        byte* decrypted = malloc(cipher_len + 1);

        AES_CBC(ciphertext, decrypted, cipher_len, key, iv, key_len, 0);

        // 패딩 제거 (PKCS 패딩: 마지막 바이트가 패딩 길이)
        size_t actual_len = cipher_len;
        if (cipher_len > 0 && (cipher_len % AES_BLOCK_SIZE) == 0) {
            byte pad_len = decrypted[cipher_len - 1];
            if (pad_len > 0 && pad_len <= AES_BLOCK_SIZE) {
                // 패딩 길이 검증: 마지막 pad_len 바이트가 모두 pad_len 값인지 확인
                int valid_padding = 1;
                size_t pad_start = cipher_len - pad_len;
                for (size_t i = pad_start; i < cipher_len; i++) {
                    if (decrypted[i] != pad_len) {
                        valid_padding = 0;
                        break;
                    }
                }
                if (valid_padding) {
                    actual_len = pad_start;
                }
            }
        }
        decrypted[actual_len] = '\0';

        printf("Decrypted text: %s\n", decrypted);

        // SHA 해시 계산 및 출력 (패딩 제거된 실제 데이터에 대한 SHA)
        if (sha_algorithm == 1) {
            byte hash[32];
            sha256(decrypted, actual_len, hash);
            printf("SHA-256 Hash of Decrypted text (HEX):\n");
            print_hex(hash, 32);
        }
        else if (sha_algorithm == 2) {
            byte hash[64];
            sha512(decrypted, actual_len, hash);
            printf("SHA-512 Hash of Decrypted text (HEX):\n");
            print_hex(hash, 64);
        }

        free(hex_input); free(ciphertext); free(decrypted);
    }
    free(key);
}

// CTR ��� �׽�Ʈ �Լ� 
void test_ctr(size_t key_len, int operation, int sha_algorithm) {
    printf("\n========== AES-CTR Mode Test (AES-%zu) ==========\n\n", key_len * 8);
    byte* key = malloc(key_len);
    byte nonce[8];
    if (!key) { fprintf(stderr, "Memory allocation failed\n"); return; }

    // ���� Ű ����
    if (generate_secure_key(key, key_len) != 0) {
        fprintf(stderr, "Failed to generate secure key\n");
        free(key);
        return;
    }
    // ���� Nonce ����
    if (generate_secure_key(nonce, 8) != 0) {
        fprintf(stderr, "Failed to generate secure nonce\n");
        free(key);
        return;
    }
    printf("Generated Key:\n"); print_hex(key, key_len);
    printf("Generated Nonce:\n"); print_hex(nonce, 8); printf("\n");

    if (operation == 1) { // Encryption
        char* plaintext_input = read_dynamic_line("Enter plaintext: ");
        if (!plaintext_input) { free(key); return; }

        size_t len = strlen(plaintext_input);
        byte* ciphertext = malloc(len);

        printf("Plaintext: %s\n", plaintext_input);
        AES_CTR((byte*)plaintext_input, ciphertext, len, key, nonce, key_len); // Encryption function call

        printf("Ciphertext (HEX):\n"); print_hex(ciphertext, len);

        // SHA 해시 계산 및 출력 (원본 plaintext에 대한 SHA)
        if (sha_algorithm == 1) {
            byte hash[32];
            sha256((byte*)plaintext_input, len, hash);
            printf("SHA-256 Hash of Plaintext (HEX):\n");
            print_hex(hash, 32);
        }
        else if (sha_algorithm == 2) {
            byte hash[64];
            sha512((byte*)plaintext_input, len, hash);
            printf("SHA-512 Hash of Plaintext (HEX):\n");
            print_hex(hash, 64);
        }

        free(plaintext_input); free(ciphertext);
    }
    else { // Decryption
        // 복호화: 키와 Nonce를 사용자로부터 입력받기
        char* key_hex = read_dynamic_line("Enter key (HEX): ");
        if (!key_hex) { free(key); return; }

        size_t key_hex_len;
        byte* key_bytes = hex_string_to_bytes(key_hex, &key_hex_len);
        if (!key_bytes || key_hex_len != key_len) {
            fprintf(stderr, "Invalid key length. Expected %zu bytes.\n", key_len);
            free(key); free(key_hex);
            if (key_bytes) free(key_bytes);
            return;
        }
        memcpy(key, key_bytes, key_len);
        free(key_hex); free(key_bytes);
        printf("Using Key:\n"); print_hex(key, key_len); printf("\n");

        char* nonce_hex = read_dynamic_line("Enter nonce (HEX): ");
        if (!nonce_hex) { free(key); return; }

        size_t nonce_hex_len;
        byte* nonce_bytes = hex_string_to_bytes(nonce_hex, &nonce_hex_len);
        if (!nonce_bytes || nonce_hex_len != 8) {
            fprintf(stderr, "Invalid nonce length. Expected 8 bytes.\n");
            free(key); free(nonce_hex);
            if (nonce_bytes) free(nonce_bytes);
            return;
        }
        memcpy(nonce, nonce_bytes, 8);
        free(nonce_hex); free(nonce_bytes);
        printf("Using Nonce:\n"); print_hex(nonce, 8); printf("\n");

        char* hex_input = read_dynamic_line("Enter ciphertext (HEX): ");
        if (!hex_input) { free(key); return; }

        size_t cipher_len;
        byte* ciphertext = hex_string_to_bytes(hex_input, &cipher_len);
        if (!ciphertext) { free(key); free(hex_input); return; }

        byte* decrypted = malloc(cipher_len + 1);

        AES_CTR(ciphertext, decrypted, cipher_len, key, nonce, key_len);
        decrypted[cipher_len] = '\0';

        printf("Decrypted text: %s\n", decrypted);

        // SHA 해시 계산 및 출력 (CTR 모드는 패딩이 없으므로 cipher_len 사용)
        if (sha_algorithm == 1) {
            byte hash[32];
            sha256(decrypted, cipher_len, hash);
            printf("SHA-256 Hash of Decrypted text (HEX):\n");
            print_hex(hash, 32);
        }
        else if (sha_algorithm == 2) {
            byte hash[64];
            sha512(decrypted, cipher_len, hash);
            printf("SHA-512 Hash of Decrypted text (HEX):\n");
            print_hex(hash, 64);
        }

        free(hex_input); free(ciphertext); free(decrypted);
    }
    free(key);
}

// --- MAIN �Լ� ---
int main() {
    int continue_program = 1;  // 프로그램 반복 실행 플래그

    while (continue_program) {
        int op_choice = 0, mode_selection = 0, key_selection = 0;
        size_t key_len = 0;

        printf("=======================================================\n");
        printf("  AES Encryption/Decryption Test Program\n");
        printf("=======================================================\n\n");

        // 1. Operation selection (Encryption / Decryption)
        while (1) {
            printf("Please select an operation:\n");
            printf("1. Encryption\n");
            printf("2. Decryption\n");
            printf("\nChoice (1-2): ");

#ifdef _WIN32
            if (scanf_s("%d", &op_choice) == 1 && (op_choice == 1 || op_choice == 2)) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#else
            if (scanf("%d", &op_choice) == 1 && (op_choice == 1 || op_choice == 2)) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#endif
            fprintf(stderr, "Invalid input. Please enter 1 or 2.\n\n");
            while (getchar() != '\n'); // Clear input buffer
        }

        // 2. Mode selection
        while (1) {
            printf("\nPlease select a test mode:\n");
            printf("1. AES-ECB Mode\n");
            printf("2. AES-CBC Mode\n");
            printf("3. AES-CTR Mode\n");
            printf("4. Test All AES Modes\n");
            printf("\nChoice (1-4): ");

#ifdef _WIN32
            if (scanf_s("%d", &mode_selection) == 1 && mode_selection >= 1 && mode_selection <= 4) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#else
            if (scanf("%d", &mode_selection) == 1 && mode_selection >= 1 && mode_selection <= 4) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#endif
            fprintf(stderr, "Invalid input. Please enter a number between 1-4.\n\n");
            while (getchar() != '\n');
        }

        // 3. SHA algorithm selection
        int sha_algorithm = 0;
        while (1) {
            printf("\nPlease select SHA algorithm:\n");
            printf("1. SHA-256\n");
            printf("2. SHA-512\n");
            printf("\nChoice (1-2): ");
#ifdef _WIN32
            if (scanf_s("%d", &sha_algorithm) == 1 && (sha_algorithm == 1 || sha_algorithm == 2)) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#else
            if (scanf("%d", &sha_algorithm) == 1 && (sha_algorithm == 1 || sha_algorithm == 2)) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#endif
            fprintf(stderr, "Invalid input. Please enter 1 or 2.\n\n");
            while (getchar() != '\n');
        }

        // 4. Key length selection (for AES modes)
        if (mode_selection >= 1 && mode_selection <= 4) {
            while (1) {
                printf("\nPlease select AES key length (128, 192, 256): ");
#ifdef _WIN32
                if (scanf_s("%d", &key_selection) == 1) {
                    while (getchar() != '\n'); // Clear input buffer after scanf
                    if (key_selection == 128) { key_len = 16; break; }
                    if (key_selection == 192) { key_len = 24; break; }
                    if (key_selection == 256) { key_len = 32; break; }
                }
#else
                if (scanf("%d", &key_selection) == 1) {
                    while (getchar() != '\n'); // Clear input buffer after scanf
                    if (key_selection == 128) { key_len = 16; break; }
                    if (key_selection == 192) { key_len = 24; break; }
                    if (key_selection == 256) { key_len = 32; break; }
                }
#endif
                else {
                    while (getchar() != '\n'); // Remove invalid input
                }
                fprintf(stderr, "Invalid key length. Please enter 128, 192, or 256.\n");
            }
        }

        // 5. Execute selected mode
        switch (mode_selection) {
        case 1:
            test_ecb(key_len, op_choice, sha_algorithm);
            break;
        case 2:
            test_cbc(key_len, op_choice, sha_algorithm);
            break;
        case 3:
            test_ctr(key_len, op_choice, sha_algorithm);
            break;
        case 4:
            printf("\n--- Testing All AES Modes (AES-%zu) ---\n", key_len * 8);
            test_ecb(key_len, op_choice, sha_algorithm);
            test_cbc(key_len, op_choice, sha_algorithm);
            test_ctr(key_len, op_choice, sha_algorithm);
            break;
        }

        printf("\n=======================================================\n");
        printf("  Test Completed!\n");
        printf("=======================================================\n");

        // 5. Continue or Exit selection
        int continue_choice = 0;
        while (1) {
            printf("What would you like to do?\n");
            printf("1. Return to the beginning\n");
            printf("2. Exit\n");
            printf("\nChoice (1-2): ");

#ifdef _WIN32
            if (scanf_s("%d", &continue_choice) == 1 && (continue_choice == 1 || continue_choice == 2)) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#else
            if (scanf("%d", &continue_choice) == 1 && (continue_choice == 1 || continue_choice == 2)) {
                while (getchar() != '\n'); // Clear input buffer after scanf
                break;
            }
#endif
            fprintf(stderr, "Invalid input. Please enter 1 or 2.\n\n");
            while (getchar() != '\n'); // Clear input buffer
        }

        if (continue_choice == 2) {
            continue_program = 0;
        }
        else {
            printf("\n");
        }
    }

    return 0;
}