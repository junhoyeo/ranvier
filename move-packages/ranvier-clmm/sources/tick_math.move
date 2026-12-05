// SPDX-License-Identifier: AGPL-3.0-or-later
// Clean-room implementation: mathematical definition and interface only.
// No pre-existing tick_math implementations were read. See CLEAN-ROOM.md.
module flowx_clmm::tick_math {
    use flowx_clmm::i32::{Self, I32};
    const BOUND: u32 = 443636;
    const MIN_PRICE: u128 = 4295048016;
    const MAX_PRICE: u128 = 79226673515401279992447579061;
    const E_TICK: u64 = 1;
    const E_PRICE: u64 = 2;
    const MASK: u256 = 0xffffffffffffffffffffffffffffffff;

    public fun min_tick(): I32 { i32::neg_from(BOUND) }
    public fun max_tick(): I32 { i32::from(BOUND) }
    public fun tick_bound(): u32 { BOUND }
    public fun min_sqrt_price(): u128 { MIN_PRICE }
    public fun max_sqrt_price(): u128 { MAX_PRICE }

    // Split at 128 bits so a 320-bit intermediate never enters a u256.
    fun mul_q128(a: u256, b: u256): u256 {
        let ah = a >> 128;
        let al = a & MASK;
        let bh = b >> 128;
        let bl = b & MASK;
        (ah * bh << 128) + ah * bl + al * bh + ((al * bl) >> 128)
    }

    public fun get_sqrt_price_at_tick(tick: I32): u128 {
        let magnitude = i32::abs_u32(tick);
        assert!(magnitude <= BOUND, E_TICK);
        let value = 1u256 << 128;
        if (i32::is_neg(tick)) {
        if (magnitude & 1 != 0) value = mul_q128(value, 340265354078544963557816517032075149313);
        if (magnitude & 2 != 0) value = mul_q128(value, 340248342086729790484326174814286782777);
        if (magnitude & 4 != 0) value = mul_q128(value, 340214320654664324051920982716015181259);
        if (magnitude & 8 != 0) value = mul_q128(value, 340146287995602323631171512101879684303);
        if (magnitude & 16 != 0) value = mul_q128(value, 340010263488231146823593991679159461443);
        if (magnitude & 32 != 0) value = mul_q128(value, 339738377640345403697157401104375502015);
        if (magnitude & 64 != 0) value = mul_q128(value, 339195258003219555707034227454543997024);
        if (magnitude & 128 != 0) value = mul_q128(value, 338111622100601834656805679988414885970);
        if (magnitude & 256 != 0) value = mul_q128(value, 335954724994790223023589805789778977699);
        if (magnitude & 512 != 0) value = mul_q128(value, 331682121138379247127172139078559817299);
        if (magnitude & 1024 != 0) value = mul_q128(value, 323299236684853023288211250268160618738);
        if (magnitude & 2048 != 0) value = mul_q128(value, 307163716377032989948697243942600083928);
        if (magnitude & 4096 != 0) value = mul_q128(value, 277268403626896220162999269216087595045);
        if (magnitude & 8192 != 0) value = mul_q128(value, 225923453940442621947126027127485391332);
        if (magnitude & 16384 != 0) value = mul_q128(value, 149997214084966997727330242082538205942);
        if (magnitude & 32768 != 0) value = mul_q128(value, 66119101136024775622716233608466517925);
        if (magnitude & 65536 != 0) value = mul_q128(value, 12847376061809297530290974190478138312);
        if (magnitude & 131072 != 0) value = mul_q128(value, 485053260817066172746253684029974020);
        if (magnitude & 262144 != 0) value = mul_q128(value, 691415978906521570653435304214167);
        } else {
        if (magnitude & 1 != 0) value = mul_q128(value, 340299380613952818054172298683778356828);
        if (magnitude & 2 != 0) value = mul_q128(value, 340316395157630557309720944892511388277);
        if (magnitude & 4 != 0) value = mul_q128(value, 340350426797146320365451916987000639415);
        if (magnitude & 8 != 0) value = mul_q128(value, 340418500286010017600988211024917209413);
        if (magnitude & 16 != 0) value = mul_q128(value, 340554688112596146811623731040025550735);
        if (magnitude & 32 != 0) value = mul_q128(value, 340827227237472341863836470820749023631);
        if (magnitude & 64 != 0) value = mul_q128(value, 341372959984650275276033597306520743141);
        if (magnitude & 128 != 0) value = mul_q128(value, 342467048360920826462928722886081615600);
        if (magnitude & 256 != 0) value = mul_q128(value, 344665755896458450296233727269387403731);
        if (magnitude & 512 != 0) value = mul_q128(value, 349105610033792638280984123280190328436);
        if (magnitude & 1024 != 0) value = mul_q128(value, 358157632615101069751276996057946695658);
        if (magnitude & 2048 != 0) value = mul_q128(value, 376971898253716117623529192837680025078);
        if (magnitude & 4096 != 0) value = mul_q128(value, 417617325748846587604282738883252442194);
        if (magnitude & 8192 != 0) value = mul_q128(value, 512527970061227098179808991519084180753);
        if (magnitude & 16384 != 0) value = mul_q128(value, 771961599044932501159214767853730668404);
        if (magnitude & 32768 != 0) value = mul_q128(value, 1751265326476546048830215005295408735410);
        if (magnitude & 65536 != 0) value = mul_q128(value, 9012897939644274835729218063218412887975);
        if (magnitude & 131072 != 0) value = mul_q128(value, 238720360403857226300850011143463043697824);
        if (magnitude & 262144 != 0) value = mul_q128(value, 167470947692649603307852627475141582849110685);
        };
        (value >> 64 as u128)
    }

    // Search the shifted, nonnegative tick domain for the greatest price <= p.
    // The maximum price is excluded, so the result is always below max_tick.
    public fun get_tick_at_sqrt_price(price: u128): I32 {
        assert!(price >= MIN_PRICE && price < MAX_PRICE, E_PRICE);
        let lo = 0u32;
        let hi = BOUND * 2;
        while (lo < hi) {
            let mid = lo + (hi - lo + 1) / 2;
            let tick = shifted_tick(mid);
            if (get_sqrt_price_at_tick(tick) <= price) lo = mid else hi = mid - 1;
        };
        shifted_tick(lo)
    }

    fun shifted_tick(value: u32): I32 {
        if (value < BOUND) i32::neg_from(BOUND - value) else i32::from(value - BOUND)
    }

    public fun is_valid_index(index: I32, tick_spacing: u32): bool {
        i32::abs_u32(index) <= BOUND && i32::abs_u32(index) % tick_spacing == 0
    }
}
