import hashlib
import subprocess
import z3

with open("bitcoin_challenge.sh") as fisier:
    continut = fisier.read()

inceput = continut.index('"[') + 2
sfarsit = continut.index(']"')
toate_instructiunile = continut[inceput:sfarsit].split()

hash_tinta = toate_instructiunile[-3]
instructiuni = toate_instructiunile[:-5]

octeti = [z3.BitVec(f"octet_{i}", 32) for i in range(33)]
rezolvator = z3.Solver()

for octet in octeti:
    rezolvator.add(z3.UGE(octet, 0), z3.ULE(octet, 255))

val_zero = z3.BitVecVal(0, 32)
val_unu = z3.BitVecVal(1, 32)


def catre_bitvec(valoare):
    return z3.BitVecVal(valoare, 32) if isinstance(valoare, int) else valoare


operatii = {
    "OP_ADD": lambda a, b: catre_bitvec(a) + catre_bitvec(b),
    "OP_SUB": lambda a, b: catre_bitvec(a) - catre_bitvec(b),
    "OP_MUL": lambda a, b: catre_bitvec(a) * catre_bitvec(b),
    "OP_DIV": lambda a, b: catre_bitvec(a) / catre_bitvec(b),
    "OP_XOR": lambda a, b: catre_bitvec(a) ^ catre_bitvec(b),
    "OP_AND": lambda a, b: catre_bitvec(a) & catre_bitvec(b),
    "OP_LSHIFT": lambda a, b: catre_bitvec(a) << catre_bitvec(b),
    "OP_RSHIFT": lambda a, b: z3.LShR(catre_bitvec(a), catre_bitvec(b)),
    "OP_NUMEQUAL": lambda a, b: z3.If(catre_bitvec(a) == catre_bitvec(b), val_unu, val_zero),
    "OP_EQUAL": lambda a, b: z3.If(catre_bitvec(a) == catre_bitvec(b), val_unu, val_zero),
    "OP_GREATERTHAN": lambda a, b: z3.If(catre_bitvec(a) > catre_bitvec(b), val_unu, val_zero),
}

stiva = ["CHEIE"]

for op in instructiuni:
    if op == "OP_SIZE":
        stiva.append(33)
    elif op == "OP_DUP":
        stiva.append(stiva[-1])
    elif op == "OP_SWAP":
        stiva[-1], stiva[-2] = stiva[-2], stiva[-1]
    elif op == "OP_LEFT":
        nr = stiva.pop()
        element = stiva.pop()
        stiva.append(("STANGA", nr) if isinstance(element, str) and element == "CHEIE" else element)
    elif op == "OP_RIGHT":
        nr = stiva.pop()
        element = stiva.pop()
        assert isinstance(element, tuple) and element[0] == "STANGA" and nr == 1
        stiva.append(octeti[element[1] - 1])
    elif op == "000a":
        stiva.append("000a")
    elif op == "OP_CAT":
        dreapta = stiva.pop()
        stanga = stiva.pop()
        assert dreapta == "000a"
        stiva.append(stanga)
    elif op == "OP_0NOTEQUAL":
        element = stiva.pop()
        stiva.append(z3.If(catre_bitvec(element) != 0, val_unu, val_zero))
    elif op == "OP_NOT":
        element = stiva.pop()
        stiva.append(z3.If(catre_bitvec(element) == 0, val_unu, val_zero))
    elif op == "OP_EQUALVERIFY":
        dreapta = stiva.pop()
        stanga = stiva.pop()
        rezolvator.add(catre_bitvec(stanga) == catre_bitvec(dreapta))
    elif op in operatii:
        dreapta = stiva.pop()
        stanga = stiva.pop()
        stiva.append(operatii[op](stanga, dreapta))
    elif op.lstrip("-").isdigit():
        stiva.append(int(op))
    else:
        raise ValueError(f"Instructiune necunoscuta: {op}")

while rezolvator.check() == z3.sat:
    solutie = rezolvator.model()
    cheie_bytes = bytes(solutie[o].as_long() for o in octeti)
    hash_sha = hashlib.sha256(cheie_bytes).digest()
    try:
        hash_final = hashlib.new("ripemd160", hash_sha).hexdigest()
    except ValueError:
        hash_final = subprocess.check_output(
            ["openssl", "dgst", "-rmd160", "-provider", "legacy", "-provider", "default"],
            input=hash_sha,
        ).decode().split()[-1]
    if hash_final == hash_tinta:
        print(cheie_bytes.hex())
        break
    rezolvator.add(z3.Or([o != solutie[o] for o in octeti]))
else:
    print("Nu s-a gasit nicio cheie valida.")

