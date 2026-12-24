"""Check an SP1 6.1 Groth16 proof the way the pinned Solidity verifier does, without an SP1 toolchain.

The constants are the verification key in contracts/tao-proof/upstream/src/v6.1.0. A test compares them.
"""

from hashlib import sha256

from py_ecc.optimized_bn128 import (
    FQ,
    FQ2,
    FQ12,
    add,
    b,
    b2,
    curve_order,
    field_modulus,
    final_exponentiate,
    is_inf,
    is_on_curve,
    multiply,
    pairing,
)

SELECTOR = bytes.fromhex("4388a21c")
VK_ROOT = 0x002F850EE998974D6CC00E50CD0814B098C05BFADE466D28573240D057F25352
PROOF_BYTES = 356

ALPHA = (
    15279411540481963483749982645131486879260751823620651493692884460296130891713,
    15872895802316430142046488442363778159164596024024981740547841316113839677454,
)
BETA_NEG = (
    (
        6145571844528009385227270901181311049451968424667282936975270874464890915386,
        12771786691609444002416405093387705070206640282801320788762089789398249455552,
    ),
    (
        4488883874756188982949192438322346627006627895205628031405236004639323835517,
        1735169520034591855846686229876971881413094324547255227368057137445726296809,
    ),
)
GAMMA_NEG = (
    (
        10857046999023057135944570762232829481370756359578518086990519993285655852781,
        11559732032986387107991004021392285783925812861821192530917403151452391805634,
    ),
    (
        13392588948715843804641432497768002650278120570034223513918757245338268106653,
        17805874995975841540914202342111839520379459829704422454583296818431106115052,
    ),
)
DELTA_NEG = (
    (
        10465707362494635227101096813108413078937487707553051407465224907243675430929,
        8014260607368773541998918215611927658290278403999176336697043972644519659243,
    ),
    (
        19389283139277148919245778864125350153699493315071306268776225113374776030523,
        16335894885742905444968709132584769120387318573561090701871591658625758958113,
    ),
)
CONSTANT = (
    20281192269339458123687070687118212311775320590888414619062163734024177320592,
    4733327396113282720944079206751955104965328647794767422434462962576999295035,
)
PUBLIC = (
    (
        6933777020392885277709527453058337947310422411038083362275568070104688005311,
        981134475045095331624771061624185350383934842154508663637397442918499383708,
    ),
    (
        4994703368938944727583784298191985234033403433117347198670233075674015451426,
        8251219283963080431419977720140972699009004688253176317231536639169726973868,
    ),
    (
        4290838847096051522936899065591427041691227664160185228987863596451823131267,
        20588566735491008722164159313316540988426258906449040460220495569364391658476,
    ),
    (
        10868099250506113890234768256645470833285719586092080686774540776807380789751,
        481415511937576118656966359026147167555048629225366340770167496559184060449,
    ),
    (
        248210862999154995000539012177951057105481472135341820587821789934938975214,
        4435539404843896136682123140600986858809597152596796648926707165831171499457,
    ),
)


def _g1(point):
    if max(point) >= field_modulus:
        raise ValueError("coordinate outside the field")
    if point == (0, 0):
        return FQ(1), FQ(1), FQ(0)
    result = FQ(point[0]), FQ(point[1]), FQ(1)
    if not is_on_curve(result, b):
        raise ValueError("point is not on the curve")
    return result


def _g2(point):
    if max(max(half) for half in point) >= field_modulus:
        raise ValueError("coordinate outside the field")
    result = FQ2(point[0]), FQ2(point[1]), FQ2([1, 0])
    if not is_on_curve(result, b2) or not is_inf(multiply(result, curve_order)):
        raise ValueError("point is not in the group")
    return result


def nonce(proof: bytes) -> int:
    """The number the prover put into the proof. Changing it afterwards breaks the proof."""
    return int.from_bytes(proof[68:100], "big")


def verify(program: str, values: bytes, proof: bytes) -> bool:
    """True if `proof` shows that `program` ran successfully and committed exactly `values`."""
    if len(proof) != PROOF_BYTES or proof[:4] != SELECTOR:
        return False
    words = [int.from_bytes(proof[at : at + 32], "big") for at in range(4, PROOF_BYTES, 32)]
    exit_code, vk_root, number, ax, ay, bx1, bx0, by1, by0, cx, cy = words
    if exit_code or vk_root != VK_ROOT:
        return False
    digest = int.from_bytes(sha256(values).digest(), "big") & ((1 << 253) - 1)
    inputs = (int(program, 16), digest, exit_code, vk_root, number)
    if max(inputs) >= curve_order:
        return False
    try:
        a, c = _g1((ax, ay)), _g1((cx, cy))
        bb = _g2(((bx0, bx1), (by0, by1)))
    except ValueError:
        return False
    total = _g1(CONSTANT)
    for point, value in zip(PUBLIC, inputs):
        total = add(total, multiply(_g1(point), value))
    result = FQ12.one()
    for right, left in ((bb, a), (_g2(DELTA_NEG), c), (_g2(BETA_NEG), _g1(ALPHA)), (_g2(GAMMA_NEG), total)):
        result *= pairing(right, left, final_exponentiate=False)
    return final_exponentiate(result) == FQ12.one()
