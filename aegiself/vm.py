"""AegisELF selective VM toolchain.

The .vm language is a deliberately small C-like integer language.  It is
meant for moving *selected* security-sensitive decision functions into the
VM (license decisions, feature gates, checksum policy) instead of rewriting a
whole application.  The Python module contains a lexer, parser, stack-machine
code generator, bytecode encoder, a reference emulator for tests, and a C
emitter for the runtime in runtime/aegis_vm.c.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass
from typing import Any

MASK64 = (1 << 64) - 1
GOLDEN = 0x9E3779B97F4A7C15
MIX_A = 0xBF58476D1CE4E5B9
MIX_B = 0x94D049BB133111EB

MAGIC = 0x41474D42
VERSION = 1


class VmError(ValueError):
    pass


# opcode -> operand count; jump operands are symbolic labels until assembly
OPCODES: dict[str, tuple[int, int]] = {
    "PUSH": (0x01, 1),
    "LOAD": (0x02, 1),
    "STORE": (0x03, 1),
    "POP": (0x04, 0),
    "DUP": (0x05, 0),
    "SWAP": (0x06, 0),
    "ADD": (0x10, 0),
    "SUB": (0x11, 0),
    "MUL": (0x12, 0),
    "DIV": (0x13, 0),
    "MOD": (0x14, 0),
    "XOR": (0x20, 0),
    "AND": (0x21, 0),
    "OR": (0x22, 0),
    "NOT": (0x23, 0),
    "SHL": (0x24, 0),
    "SHR": (0x25, 0),
    "SAR": (0x26, 0),
    "LNOT": (0x27, 0),
    "EQ": (0x30, 0),
    "NE": (0x31, 0),
    "LT": (0x32, 0),
    "LE": (0x33, 0),
    "GT": (0x34, 0),
    "GE": (0x35, 0),
    "JMP": (0x40, 1),
    "JZ": (0x41, 1),
    "JNZ": (0x42, 1),
    "NOP": (0x60, 0),
    "RET": (0x70, 0),
    "TRAP": (0x71, 0),
}
JUMPS = {"JMP", "JZ", "JNZ"}


def splitmix64(x: int) -> int:
    x = (x + GOLDEN) & MASK64
    x = ((x ^ (x >> 30)) * MIX_A) & MASK64
    x = ((x ^ (x >> 27)) * MIX_B) & MASK64
    return (x ^ (x >> 31)) & MASK64


def word_mask(seed: int, index: int) -> int:
    return splitmix64(seed ^ ((index * GOLDEN) & MASK64))


def encode_words(words: list[int], seed: int) -> list[int]:
    return [(word & MASK64) ^ word_mask(seed, i) for i, word in enumerate(words)]


def decode_words(encoded: list[int], seed: int) -> list[int]:
    return [(raw & MASK64) ^ word_mask(seed, i) for i, raw in enumerate(encoded)]


# ---------------------------------------------------------------------------
# lexer / parser
# ---------------------------------------------------------------------------

KEYWORDS = {"fn", "let", "if", "else", "while", "return"}
TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(//[^\n]*)|(\#[^\n]*)|(/\*.*?\*/)|"
    r"(0[xX][0-9a-fA-F]+)|(\d+)|([A-Za-z_][A-Za-z0-9_]*)|"
    r"(==|!=|<=|>=|<<|>>|&&|\|\||[-+*/%^&|~!<>(){},;=])"
    r")",
    re.S,
)
OPS3 = ("==", "!=", "<=", ">=", "<<", ">>", "&&", "||")


@dataclass(frozen=True)
class Token:
    kind: str  # IDENT, NUM, OP, EOF
    value: str
    pos: int


def lex(source: str) -> list[Token]:
    tokens: list[Token] = []
    pos = 0
    n = len(source)
    while pos < n:
        if source[pos:].strip() == "":
            break
        match = TOKEN_RE.match(source, pos)
        if not match:
            snippet = source[pos:pos + 24]
            raise VmError(f"VM lex error at {pos}: {snippet!r}")
        pos = match.end()
        if match.group(1) is not None or match.group(2) is not None or match.group(3) is not None:
            continue
        if match.group(4) is not None or match.group(5) is not None:
            tokens.append(Token("NUM", match.group(4) or match.group(5), pos))
        elif match.group(6) is not None:
            value = match.group(6)
            kind = "KW" if value in KEYWORDS else "IDENT"
            tokens.append(Token(kind, value, pos))
        else:
            tokens.append(Token("OP", match.group(7), pos))
    tokens.append(Token("EOF", "", n))
    return tokens


class Parser:
    def __init__(self, source: str):
        self.tokens = lex(source)
        self.i = 0

    def peek(self) -> Token:
        return self.tokens[self.i]

    def take(self) -> Token:
        token = self.tokens[self.i]
        self.i += 1
        return token

    def expect(self, value: str) -> Token:
        token = self.take()
        if token.value != value:
            raise VmError(f"VM parse error at {token.pos}: expected {value!r}, got {token.value!r}")
        return token

    def expect_ident(self) -> str:
        token = self.take()
        if token.kind != "IDENT":
            raise VmError(f"VM parse error at {token.pos}: expected identifier, got {token.value!r}")
        return token.value

    def parse(self) -> list[dict[str, Any]]:
        functions = []
        while self.peek().kind != "EOF":
            functions.append(self.parse_function())
        if not functions:
            raise VmError("VM source defines no functions")
        return functions

    def parse_function(self) -> dict[str, Any]:
        self.expect("fn")
        name = self.expect_ident()
        self.expect("(")
        params: list[str] = []
        if self.peek().value != ")":
            while True:
                params.append(self.expect_ident())
                if self.peek().value == ",":
                    self.take()
                    continue
                break
        self.expect(")")
        body = self.parse_block()
        if len(set(params)) != len(params):
            raise VmError(f"duplicate parameter in {name}")
        return {"name": name, "params": params, "body": body}

    def parse_block(self) -> list[Any]:
        self.expect("{")
        body = []
        while self.peek().value != "}":
            if self.peek().kind == "EOF":
                raise VmError("unterminated block")
            body.append(self.parse_statement())
        self.expect("}")
        return body

    def parse_statement(self) -> Any:
        token = self.peek()
        if token.value == "{":
            return ("block", self.parse_block())
        if token.value == "let":
            self.take()
            name = self.expect_ident()
            self.expect("=")
            expr = self.parse_expr()
            self.expect(";")
            return ("let", name, expr)
        if token.kind == "KW" and token.value == "if":
            self.take()
            self.expect("(")
            cond = self.parse_expr()
            self.expect(")")
            then_body = self.parse_statement()
            else_body = None
            if self.peek().value == "else":
                self.take()
                else_body = self.parse_statement()
            return ("if", cond, then_body, else_body)
        if token.kind == "KW" and token.value == "while":
            self.take()
            self.expect("(")
            cond = self.parse_expr()
            self.expect(")")
            body = self.parse_statement()
            return ("while", cond, body)
        if token.kind == "KW" and token.value == "return":
            self.take()
            if self.peek().value == ";":
                self.take()
                return ("return", None)
            expr = self.parse_expr()
            self.expect(";")
            return ("return", expr)
        if token.value == ";":
            self.take()
            return ("nop",)
        if token.kind == "IDENT":
            name = self.take().value
            self.expect("=")
            expr = self.parse_expr()
            self.expect(";")
            return ("assign", name, expr)
        raise VmError(f"VM parse error at {token.pos}: unexpected {token.value!r}")

    # expression precedence (lowest to highest)
    def parse_expr(self) -> Any:
        return self.parse_binary(0)

    LEVELS = [
        ("||",),
        ("&&",),
        ("|",),
        ("^",),
        ("&",),
        ("==", "!="),
        ("<", "<=", ">", ">="),
        ("<<", ">>"),
        ("+", "-"),
        ("*", "/", "%"),
    ]

    def parse_binary(self, level: int) -> Any:
        if level >= len(self.LEVELS):
            return self.parse_unary()
        left = self.parse_binary(level + 1)
        while self.peek().kind == "OP" and self.peek().value in self.LEVELS[level]:
            op = self.take().value
            right = self.parse_binary(level + 1)
            left = ("bin", op, left, right)
        return left

    def parse_unary(self) -> Any:
        if self.peek().kind == "OP" and self.peek().value in ("-", "~", "!", "+"):
            op = self.take().value
            return ("un", op, self.parse_unary())
        return self.parse_primary()

    def parse_primary(self) -> Any:
        token = self.take()
        if token.kind == "NUM":
            value = int(token.value, 16) if token.value.lower().startswith("0x") else int(token.value, 10)
            if not 0 <= value <= MASK64:
                raise VmError(f"integer literal out of 64-bit range at {token.pos}")
            return ("num", value)
        if token.kind == "IDENT":
            return ("var", token.value)
        if token.value == "(":
            expr = self.parse_expr()
            self.expect(")")
            return expr
        raise VmError(f"VM parse error at {token.pos}: unexpected {token.value!r}")


# ---------------------------------------------------------------------------
# compiler: AST -> symbolic instructions/labels
# ---------------------------------------------------------------------------

class Compiler:
    def __init__(self, function: dict[str, Any]):
        self.fn = function
        self.items: list[Any] = []
        self.locals: dict[str, int] = {}
        self.label_counter = 0
        for index, param in enumerate(function["params"]):
            self.locals[param] = index

    def new_label(self, hint: str) -> str:
        self.label_counter += 1
        return f"L_{hint}_{self.label_counter}"

    def emit(self, op: str, *operands: Any) -> None:
        self.items.append(("insn", op, operands))

    def label(self, name: str) -> None:
        self.items.append(("label", name))

    def compile(self) -> tuple[list[Any], int]:
        for statement in self.fn["body"]:
            self.compile_statement(statement)
        self.emit("PUSH", 0)
        self.emit("RET")
        return self.items, len(self.locals)

    def compile_statement(self, statement: Any) -> None:
        kind = statement[0]
        if kind == "block":
            for inner in statement[1]:
                self.compile_statement(inner)
            return
        if kind == "nop":
            return
        if kind == "let":
            _, name, expr = statement
            if name in self.locals:
                raise VmError(f"duplicate local {name} in {self.fn['name']}")
            self.compile_expr(expr)
            index = len(self.locals)
            self.locals[name] = index
            self.emit("STORE", index)
            return
        if kind == "assign":
            _, name, expr = statement
            if name not in self.locals:
                raise VmError(f"assignment to unknown local {name} in {self.fn['name']}")
            self.compile_expr(expr)
            self.emit("STORE", self.locals[name])
            return
        if kind == "return":
            if statement[1] is None:
                self.emit("PUSH", 0)
            else:
                self.compile_expr(statement[1])
            self.emit("RET")
            return
        if kind == "if":
            _, cond, then_body, else_body = statement
            else_label = self.new_label("else")
            end_label = self.new_label("endif")
            self.compile_expr(cond)
            self.emit("JZ", else_label)
            self.compile_statement(then_body)
            if else_body is not None:
                self.emit("JMP", end_label)
            self.label(else_label)
            if else_body is not None:
                self.compile_statement(else_body)
                self.label(end_label)
            return
        if kind == "while":
            _, cond, body = statement
            start = self.new_label("while")
            end = self.new_label("endwhile")
            self.label(start)
            self.compile_expr(cond)
            self.emit("JZ", end)
            self.compile_statement(body)
            self.emit("JMP", start)
            self.label(end)
            return
        raise VmError(f"unsupported statement {kind}")

    def compile_expr(self, expr: Any) -> None:
        kind = expr[0]
        if kind == "num":
            self.emit("PUSH", expr[1])
            return
        if kind == "var":
            name = expr[1]
            if name not in self.locals:
                raise VmError(f"unknown local {name} in {self.fn['name']}")
            self.emit("LOAD", self.locals[name])
            return
        if kind == "un":
            op, inner = expr[1], expr[2]
            if op == "+":
                self.compile_expr(inner)
            elif op == "-":
                self.emit("PUSH", 0)
                self.compile_expr(inner)
                self.emit("SUB")
            elif op == "~":
                self.compile_expr(inner)
                self.emit("NOT")
            elif op == "!":
                self.compile_expr(inner)
                self.emit("LNOT")
            else:
                raise VmError(f"unsupported unary operator {op}")
            return
        if kind == "bin":
            _, op, left, right = expr
            if op == "&&":
                false_label = self.new_label("and_false")
                end_label = self.new_label("and_end")
                self.compile_expr(left)
                self.emit("JZ", false_label)
                self.compile_expr(right)
                self.emit("JZ", false_label)
                self.emit("PUSH", 1)
                self.emit("JMP", end_label)
                self.label(false_label)
                self.emit("PUSH", 0)
                self.label(end_label)
                return
            if op == "||":
                true_label = self.new_label("or_true")
                end_label = self.new_label("or_end")
                self.compile_expr(left)
                self.emit("JNZ", true_label)
                self.compile_expr(right)
                self.emit("JNZ", true_label)
                self.emit("PUSH", 0)
                self.emit("JMP", end_label)
                self.label(true_label)
                self.emit("PUSH", 1)
                self.label(end_label)
                return
            self.compile_expr(left)
            self.compile_expr(right)
            mapping = {
                "+": "ADD", "-": "SUB", "*": "MUL", "/": "DIV", "%": "MOD",
                "^": "XOR", "&": "AND", "|": "OR", "<<": "SHL", ">>": "SAR",
                "==": "EQ", "!=": "NE", "<": "LT", "<=": "LE", ">": "GT", ">=": "GE",
            }
            if op not in mapping:
                raise VmError(f"unsupported binary operator {op}")
            self.emit(mapping[op])
            return
        raise VmError(f"unsupported expression {kind}")


def assemble_items(items: list[Any]) -> list[int]:
    """Resolve labels and emit decoded words."""
    labels: dict[str, int] = {}
    words: list[int] = []
    fixups: list[tuple[int, str]] = []
    for item in items:
        if item[0] == "label":
            name = item[1]
            if name in labels:
                raise VmError(f"duplicate label {name}")
            labels[name] = len(words)
            continue
        _, op, operands = item
        if op not in OPCODES:
            raise VmError(f"unknown VM opcode {op}")
        opcode, noperands = OPCODES[op]
        if len(operands) != noperands:
            raise VmError(f"{op} expects {noperands} operands, got {len(operands)}")
        words.append(opcode)
        for operand in operands:
            if op in JUMPS:
                if not isinstance(operand, str):
                    raise VmError(f"{op} requires a label")
                fixups.append((len(words), operand))
                words.append(0)
            else:
                if not isinstance(operand, int):
                    raise VmError(f"{op} requires an integer operand")
                words.append(operand & MASK64)
    for index, label in fixups:
        if label not in labels:
            raise VmError(f"undefined branch label {label}")
        words[index] = labels[label]
    return words


@dataclass
class AssemblableFunction:
    name: str
    argc: int
    nlocals: int
    words: list[int]  # decoded words
    seed: int
    encoded: list[int]


def compile_function(function: dict[str, Any], seed: int | None = None) -> AssemblableFunction:
    compiler = Compiler(function)
    items, nlocals = compiler.compile()
    words = assemble_items(items)
    if nlocals > 128:
        raise VmError(f"{function['name']}: too many locals ({nlocals})")
    seed = random.getrandbits(64) if seed is None else seed & MASK64
    if len(words) > 0xFFFFFFFF:
        raise VmError("VM function too large")
    return AssemblableFunction(function["name"], len(function["params"]),
                               nlocals, words, seed, encode_words(words, seed))


def compile_source(source: str, seed: int | None = None) -> list[AssemblableFunction]:
    functions = Parser(source).parse()
    names = [fn["name"] for fn in functions]
    if len(set(names)) != len(names):
        raise VmError("duplicate function name")
    return [compile_function(fn, seed) for fn in functions]


# ---------------------------------------------------------------------------
# reference emulator (used by tests; C runtime must agree)
# ---------------------------------------------------------------------------

def _s64(value: int) -> int:
    value &= MASK64
    return value - (1 << 64) if value & (1 << 63) else value


def _u64(value: int) -> int:
    return value & MASK64


def _c_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def emulate_function(fn: AssemblableFunction, args: list[int]) -> int:
    if len(args) != fn.argc:
        raise VmError("argument count mismatch")
    code = decode_words(fn.encoded, fn.seed)
    locals_ = [0] * fn.nlocals
    for i, arg in enumerate(args):
        locals_[i] = _u64(arg)
    stack: list[int] = []
    pc = 0
    pushed = {}

    def pop() -> int:
        if not stack:
            raise VmError("stack underflow")
        return stack.pop()

    while True:
        if pc >= len(code):
            raise VmError("bytecode truncated")
        op = code[pc]
        pc += 1

        def operand() -> int:
            nonlocal pc
            if pc >= len(code):
                raise VmError("bytecode truncated")
            value = code[pc]
            pc += 1
            return value

        if op == 0x01:
            stack.append(_u64(operand()))
        elif op == 0x02:
            index = operand()
            if index >= len(locals_):
                raise VmError("local index out of range")
            stack.append(locals_[index])
        elif op == 0x03:
            index = operand()
            if index >= len(locals_):
                raise VmError("local index out of range")
            locals_[index] = _u64(pop())
        elif op == 0x04:
            pop()
        elif op == 0x05:
            if not stack:
                raise VmError("stack underflow")
            stack.append(stack[-1])
        elif op == 0x06:
            if len(stack) < 2:
                raise VmError("stack underflow")
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif op in (0x10, 0x11, 0x12, 0x13, 0x14, 0x20, 0x21, 0x22, 0x23, 0x24,
                    0x25, 0x26, 0x27, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35):
            if op == 0x23:
                stack.append(_u64(~pop()))
                continue
            if op == 0x27:
                stack.append(1 if pop() == 0 else 0)
                continue
            b = pop()
            a = pop()
            sa, sb = _s64(a), _s64(b)
            if op == 0x10:
                r = a + b
            elif op == 0x11:
                r = a - b
            elif op == 0x12:
                r = a * b
            elif op == 0x13:
                if b == 0:
                    raise VmError("division by zero")
                r = sa if (sa == -(1 << 63) and sb == -1) else _c_div(sa, sb)
            elif op == 0x14:
                if b == 0:
                    raise VmError("modulo by zero")
                r = 0 if (sa == -(1 << 63) and sb == -1) else sa - _c_div(sa, sb) * sb
            elif op == 0x20:
                r = a ^ b
            elif op == 0x21:
                r = a & b
            elif op == 0x22:
                r = a | b
            elif op == 0x24:
                r = a << (b & 63)
            elif op == 0x25:
                r = a >> (b & 63)
            elif op == 0x26:
                r = sa >> (b & 63)
            elif op == 0x30:
                r = 1 if a == b else 0
            elif op == 0x31:
                r = 1 if a != b else 0
            elif op == 0x32:
                r = 1 if sa < sb else 0
            elif op == 0x33:
                r = 1 if sa <= sb else 0
            elif op == 0x34:
                r = 1 if sa > sb else 0
            elif op == 0x35:
                r = 1 if sa >= sb else 0
            else:
                raise VmError("unknown opcode")
            stack.append(_u64(r))
        elif op in (0x40, 0x41, 0x42):
            target = operand()
            if target > len(code):
                raise VmError("jump target out of range")
            if op == 0x40:
                pc = target
            else:
                cond = pop()
                if (op == 0x41 and cond == 0) or (op == 0x42 and cond != 0):
                    pc = target
        elif op == 0x60:
            pass
        elif op == 0x70:
            return _s64(pop())
        elif op == 0x71:
            raise VmError("trap")
        else:
            raise VmError(f"unknown opcode {op:#x}")


# ---------------------------------------------------------------------------
# C / header emission
# ---------------------------------------------------------------------------

def emit_c(functions: list[AssemblableFunction]) -> str:
    lines = [
        "/* Generated by aegis-vm-as.  Do not edit by hand. */",
        '#include "aegis_vm.h"',
        "",
    ]
    for i, fn in enumerate(functions):
        lines.append(f"static const uint64_t aegis_code_{i}[] = {{")
        for j in range(0, len(fn.encoded), 4):
            chunk = ", ".join(f"0x{word:016x}ULL" for word in fn.encoded[j:j + 4])
            lines.append(f"    {chunk},")
        lines.append("};")
        lines.append(f'static const char aegis_name_{i}[] = "{fn.name}";')
        lines.append("")
    lines.append("const aegis_vm_func aegis_vm_functions[] = {")
    for i, fn in enumerate(functions):
        lines.append(
            "    {AEGIS_VM_MAGIC, AEGIS_VM_VERSION, "
            f"{fn.argc}u, {fn.nlocals}u, 0u, {len(fn.words)}u, 0u, "
            f"0x{fn.seed:016x}ULL, aegis_code_{i}, aegis_name_{i}}},"
        )
    lines.append("    {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0, 0},")
    lines.append("};")
    lines.append("")
    return "\n".join(lines)


def emit_header(functions: list[AssemblableFunction]) -> str:
    lines = [
        "/* Generated by aegis-vm-as.  Convenience typed wrappers. */",
        "#ifndef AEGIS_VM_WRAPPERS_H",
        "#define AEGIS_VM_WRAPPERS_H",
        '#include "aegis_vm.h"',
        "",
    ]
    for fn in functions:
        params = ", ".join(f"int64_t a{i}" for i in range(fn.argc))
        if fn.argc:
            call = (f"    int64_t args[{fn.argc}] = {{"
                    + ", ".join(f"a{i}" for i in range(fn.argc)) + "};\n"
                    f'    return aegis_vm_call("{fn.name}", args, {fn.argc});')
        else:
            call = f'    return aegis_vm_call("{fn.name}", 0, 0);'
        lines.append(f"static inline int64_t aegis_vm_{fn.name}({params}) {{")
        lines.append(call)
        lines.append("}")
        lines.append("")
    lines.append("#endif /* AEGIS_VM_WRAPPERS_H */")
    lines.append("")
    return "\n".join(lines)
