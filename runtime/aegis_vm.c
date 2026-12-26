/*
 * AegisELF selective VM runtime.
 *
 * Stack machine, 64-bit words, 15 opcodes groups.  Bytecode is stored masked
 * word-by-word: mask(i) = SplitMix64(seed + i * 0x9E3779B97F4A7C15).  Index
 * based masks keep branches valid while removing direct bytecode constants
 * from strings/dump output.
 *
 * This is a small, auditable interpreter; extend the opcode table in
 * aegiself/vm.py and the switch below together.
 */
#include "aegis_vm.h"

#include <string.h>

#define AEGIS_STACK_MAX 256u
#define AEGIS_LOCAL_MAX 128u

enum {
    OP_PUSH = 0x01,
    OP_LOAD = 0x02,
    OP_STORE = 0x03,
    OP_POP = 0x04,
    OP_DUP = 0x05,
    OP_SWAP = 0x06,
    OP_ADD = 0x10,
    OP_SUB = 0x11,
    OP_MUL = 0x12,
    OP_DIV = 0x13,
    OP_MOD = 0x14,
    OP_XOR = 0x20,
    OP_AND = 0x21,
    OP_OR = 0x22,
    OP_NOT = 0x23,
    OP_SHL = 0x24,
    OP_SHR = 0x25,
    OP_SAR = 0x26,
    OP_LNOT = 0x27,
    OP_EQ = 0x30,
    OP_NE = 0x31,
    OP_LT = 0x32,
    OP_LE = 0x33,
    OP_GT = 0x34,
    OP_GE = 0x35,
    OP_JMP = 0x40,
    OP_JZ = 0x41,
    OP_JNZ = 0x42,
    OP_NOP = 0x60,
    OP_RET = 0x70,
    OP_TRAP = 0x71
};

static _Thread_local const char *g_last_error = "no error";

static const char *set_error(const char *message) {
    g_last_error = message;
    return message;
}

const char *aegis_vm_last_error(void) {
    return g_last_error;
}

static uint64_t splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static uint64_t word_mask(uint64_t seed, uint32_t index) {
    return splitmix64(seed ^ ((uint64_t)index * 0x9E3779B97F4A7C15ULL));
}

static int64_t signed_of(uint64_t v) { return (int64_t)v; }

int64_t aegis_vm_call_direct(const aegis_vm_func *fn, const int64_t *args, size_t argc) {
    if (fn == NULL || fn->name == NULL) {
        set_error("null or unterminated function descriptor");
        return 0;
    }
    if (fn->magic != AEGIS_VM_MAGIC || fn->version != AEGIS_VM_VERSION) {
        set_error("bad VM function header");
        return 0;
    }
    if (fn->nwords == 0 || fn->code == NULL) {
        set_error("empty VM bytecode");
        return 0;
    }
    if (argc != fn->argc) {
        set_error("VM argument count mismatch");
        return 0;
    }
    if (fn->nlocals < fn->argc || fn->nlocals > AEGIS_LOCAL_MAX) {
        set_error("VM local frame is out of range");
        return 0;
    }

    uint64_t locals[AEGIS_LOCAL_MAX];
    uint64_t stack[AEGIS_STACK_MAX];
    for (uint32_t i = 0; i < AEGIS_LOCAL_MAX; i++) locals[i] = 0;
    for (uint32_t i = 0; i < AEGIS_LOCAL_MAX; i++) stack[i] = 0;
    for (uint32_t i = 0; i < fn->argc; i++) locals[i] = (uint64_t)args[i];

    uint32_t pc = 0;
    uint32_t sp = 0;
    int64_t result = 0;
    const uint32_t nwords = fn->nwords;
    const uint64_t seed = fn->seed;

#define VM_FETCH(dst) do {                                                     \
        if (pc >= nwords) { set_error("VM bytecode truncated"); goto vm_error; } \
        uint64_t raw_ = fn->code[pc];                                          \
        (dst) = raw_ ^ word_mask(seed, pc);                                    \
        pc++;                                                                  \
    } while (0)

#define VM_PUSH(v) do {                                                        \
        if (sp >= AEGIS_STACK_MAX) { set_error("VM stack overflow"); goto vm_error; } \
        stack[sp++] = (uint64_t)(v);                                           \
    } while (0)

#define VM_POP(dst) do {                                                       \
        if (sp == 0) { set_error("VM stack underflow"); goto vm_error; }       \
        (dst) = stack[--sp];                                                   \
    } while (0)

    for (;;) {
        uint64_t op;
        VM_FETCH(op);
        switch (op) {
        case OP_PUSH: {
            uint64_t imm;
            VM_FETCH(imm);
            VM_PUSH(imm);
            break;
        }
        case OP_LOAD: {
            uint64_t idx;
            VM_FETCH(idx);
            if (idx >= fn->nlocals) { set_error("VM local index out of range"); goto vm_error; }
            VM_PUSH(locals[idx]);
            break;
        }
        case OP_STORE: {
            uint64_t idx, value;
            VM_FETCH(idx);
            if (idx >= fn->nlocals) { set_error("VM local index out of range"); goto vm_error; }
            VM_POP(value);
            locals[idx] = value;
            break;
        }
        case OP_POP: {
            uint64_t unused;
            VM_POP(unused);
            break;
        }
        case OP_DUP: {
            uint64_t value;
            if (sp == 0) { set_error("VM stack underflow"); goto vm_error; }
            value = stack[sp - 1];
            VM_PUSH(value);
            break;
        }
        case OP_SWAP: {
            if (sp < 2) { set_error("VM stack underflow"); goto vm_error; }
            uint64_t tmp = stack[sp - 1];
            stack[sp - 1] = stack[sp - 2];
            stack[sp - 2] = tmp;
            break;
        }
        case OP_ADD: case OP_SUB: case OP_MUL: case OP_DIV: case OP_MOD:
        case OP_XOR: case OP_AND: case OP_OR: case OP_SHL: case OP_SHR: case OP_SAR:
        case OP_EQ: case OP_NE: case OP_LT: case OP_LE: case OP_GT: case OP_GE: {
            uint64_t b, a, r = 0;
            VM_POP(b);
            VM_POP(a);
            switch (op) {
            case OP_ADD: r = a + b; break;
            case OP_SUB: r = a - b; break;
            case OP_MUL: r = a * b; break;
            case OP_DIV:
                if (b == 0) { set_error("VM division by zero"); goto vm_error; }
                if ((int64_t)a == INT64_MIN && (int64_t)b == -1) r = (uint64_t)INT64_MIN;
                else r = (uint64_t)((int64_t)a / (int64_t)b);
                break;
            case OP_MOD:
                if (b == 0) { set_error("VM modulo by zero"); goto vm_error; }
                if ((int64_t)a == INT64_MIN && (int64_t)b == -1) r = 0;
                else r = (uint64_t)((int64_t)a % (int64_t)b);
                break;
            case OP_XOR: r = a ^ b; break;
            case OP_AND: r = a & b; break;
            case OP_OR: r = a | b; break;
            case OP_SHL: r = a << (b & 63u); break;
            case OP_SHR: r = a >> (b & 63u); break;
            case OP_SAR: r = (uint64_t)((int64_t)a >> (b & 63u)); break;
            case OP_EQ: r = (a == b) ? 1u : 0u; break;
            case OP_NE: r = (a != b) ? 1u : 0u; break;
            case OP_LT: r = ((int64_t)a < (int64_t)b) ? 1u : 0u; break;
            case OP_LE: r = ((int64_t)a <= (int64_t)b) ? 1u : 0u; break;
            case OP_GT: r = ((int64_t)a > (int64_t)b) ? 1u : 0u; break;
            case OP_GE: r = ((int64_t)a >= (int64_t)b) ? 1u : 0u; break;
            default: break;
            }
            VM_PUSH(r);
            break;
        }
        case OP_NOT: {
            uint64_t a;
            VM_POP(a);
            VM_PUSH(~a);
            break;
        }
        case OP_LNOT: {
            uint64_t a;
            VM_POP(a);
            VM_PUSH(a == 0 ? 1u : 0u);
            break;
        }
        case OP_JMP: {
            uint64_t target;
            VM_FETCH(target);
            if (target > nwords) { set_error("VM jump target out of range"); goto vm_error; }
            pc = (uint32_t)target;
            break;
        }
        case OP_JZ: case OP_JNZ: {
            uint64_t target, cond;
            VM_FETCH(target);
            if (target > nwords) { set_error("VM jump target out of range"); goto vm_error; }
            VM_POP(cond);
            if ((op == OP_JZ && cond == 0) || (op == OP_JNZ && cond != 0)) {
                pc = (uint32_t)target;
            }
            break;
        }
        case OP_NOP:
            break;
        case OP_RET: {
            uint64_t value;
            VM_POP(value);
            result = signed_of(value);
            goto vm_done;
        }
        case OP_TRAP:
            set_error("VM reached trap");
            goto vm_error;
        default:
            set_error("VM unknown opcode");
            goto vm_error;
        }
    }

vm_done:
    for (uint32_t i = 0; i < AEGIS_LOCAL_MAX; i++) locals[i] = 0;
    for (uint32_t i = 0; i < AEGIS_STACK_MAX; i++) stack[i] = 0;
    return result;

vm_error:
    for (uint32_t i = 0; i < AEGIS_LOCAL_MAX; i++) locals[i] = 0;
    for (uint32_t i = 0; i < AEGIS_STACK_MAX; i++) stack[i] = 0;
    return 0;

#undef VM_FETCH
#undef VM_PUSH
#undef VM_POP
}

int64_t aegis_vm_call(const char *name, const int64_t *args, size_t argc) {
    if (name == NULL) {
        set_error("null VM function name");
        return 0;
    }
    for (size_t i = 0; i < 65536; i++) {
        const aegis_vm_func *fn = &aegis_vm_functions[i];
        if (fn->name == NULL) break;
        if (strcmp(fn->name, name) == 0) {
            return aegis_vm_call_direct(fn, args, argc);
        }
    }
    set_error("unknown VM function");
    return 0;
}
