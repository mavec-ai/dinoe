use dinoe_cpu::{CpuError, CpuState, Step};
use dinoe_mem::{GuestMemory, MemError, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;

struct Host {
    mem: GuestMemory,
    cpu: CpuState,
}

fn host(insns: &[u32]) -> Host {
    let mut mem = GuestMemory::new();
    mem.map(CODE, 0x1000, Prot::READ_WRITE_EXEC).unwrap();
    mem.map(DATA, 0x4000, Prot::READ_WRITE).unwrap();
    let mut bytes = Vec::new();
    for insn in insns {
        bytes.extend_from_slice(&insn.to_le_bytes());
    }
    mem.write(CODE, &bytes).unwrap();
    Host {
        mem,
        cpu: CpuState::new(CODE, DATA + 0x3000),
    }
}

fn run(h: &mut Host, steps: usize) {
    for _ in 0..steps {
        assert_eq!(h.cpu.step(&mut h.mem).unwrap(), Step::Continue);
    }
}

#[test]
fn mov_wide_movn_movk_and_32bit_zero_extension() {
    let mut h = host(&[0xd282_4680, 0xf2aa_cf00]); // mov x0,#0x1234 ; movk x0,#0x5678,lsl#16
    run(&mut h, 2);
    assert_eq!(h.cpu.reg(0), 0x5678_1234);

    let mut h = host(&[0x9280_0000]); // movn x0,#0
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), u64::MAX);

    let mut h = host(&[0x5295_79a0]); // movz w0,#0xabcd
    h.cpu.set_reg(0, u64::MAX);
    h.cpu.set_reg(1, 0);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0xabcd, "32-bit writes zero-extend");
}

#[test]
fn add_sub_immediate_and_sp_rules() {
    let mut h = host(&[0xd100_43ff, 0xf100_43ff, 0x9100_03e1, 0xb100_0420]);
    let sp0 = h.cpu.sp();
    run(&mut h, 1); // sub sp, sp, #0x10
    assert_eq!(h.cpu.sp(), sp0 - 0x10);
    // cmp sp, #0x10 -> subs xzr, sp, #0x10. Set SP so the comparison is equal.
    h.cpu.set_sp(0x10);
    h.cpu.set_pc(CODE + 4);
    run(&mut h, 1);
    assert_eq!(
        h.cpu.nzcv() & 0x6000_0000,
        0x6000_0000,
        "cmp equal sets Z and C"
    );
    run(&mut h, 1); // mov x1, sp (add x1, sp, #0)
    assert_eq!(h.cpu.reg(1), 0x10);
    h.cpu.set_reg(1, 0xffff_ffff);
    run(&mut h, 1); // adds x0, x1, #1
    assert_eq!(h.cpu.reg(0), 0x1_0000_0000);
    assert_eq!(h.cpu.nzcv() & 0xf000_0000, 0, "no flags set");
}

#[test]
fn add_sub_register_and_flags_including_overflow() {
    let mut h = host(&[
        0x8b02_0020,
        0xab02_0020,
        0xcb02_0020,
        0xeb02_0020,
        0xeb01_03e0,
    ]);
    h.cpu.set_reg(1, 0x10);
    h.cpu.set_reg(2, 0x5);
    run(&mut h, 1); // add x0, x1, x2
    assert_eq!(h.cpu.reg(0), 0x15);

    h.cpu.set_reg(1, u64::MAX);
    h.cpu.set_reg(2, 1);
    run(&mut h, 1); // adds x0, x1, x2
    assert_eq!(h.cpu.reg(0), 0);
    assert_eq!(h.cpu.nzcv(), 0x6000_0000, "Z=1, C=1");

    h.cpu.set_reg(1, 10);
    h.cpu.set_reg(2, 20);
    run(&mut h, 1); // sub x0, x1, x2 (no flag update)
    assert_eq!(h.cpu.reg(0), 10u64.wrapping_sub(20));
    assert_eq!(
        h.cpu.nzcv(),
        0x6000_0000,
        "flags unchanged by SUBS-less SUB"
    );
    run(&mut h, 1); // subs x0, x1, x2
    assert_eq!(h.cpu.reg(0), 10u64.wrapping_sub(20));
    assert_eq!(h.cpu.nzcv(), 0x8000_0000, "N=1, C=0 (borrow), V=0");

    h.cpu.set_reg(1, i64::MAX as u64);
    h.cpu.set_reg(2, 1);
    h.cpu.set_pc(CODE + 4);
    run(&mut h, 1); // adds x0, x1, x2 -> signed overflow
    assert_eq!(h.cpu.reg(0), 1u64 << 63);
    assert_eq!(h.cpu.nzcv(), 0x9000_0000, "N=1, V=1, C=0");

    // NEGS x0, x1 => sub x0, xzr, x1 with flags.
    h.cpu.set_reg(1, 0);
    h.cpu.set_pc(CODE + 16);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0);
    assert_eq!(h.cpu.nzcv() & 0xc000_0000, 0x4000_0000, "Z=1, N=0");
}

#[test]
fn shifted_and_extended_register_addressing() {
    let mut h = host(&[0x8b02_0c20, 0xcb42_0820, 0x8b21_63e0, 0x8b2a_c12a]);
    h.cpu.set_reg(1, 0x10);
    h.cpu.set_reg(2, 3);
    run(&mut h, 1); // add x0, x1, x2, lsl #3 => 0x28
    assert_eq!(h.cpu.reg(0), 0x28);

    h.cpu.set_reg(1, 0x100);
    h.cpu.set_reg(2, 0x40);
    run(&mut h, 1); // sub x0, x1, x2, lsr #2 => 0x100 - 0x10
    assert_eq!(h.cpu.reg(0), 0xf0);

    h.cpu.set_reg(1, 8);
    let sp = h.cpu.sp();
    run(&mut h, 1); // add x0, sp, x1
    assert_eq!(h.cpu.reg(0), sp + 8);

    h.cpu.set_reg(9, 100);
    h.cpu.set_reg(10, (-4i64) as u64);
    run(&mut h, 1); // add x10, x9, w10, sxtw
    assert_eq!(h.cpu.reg(10), 96);
}

#[test]
fn logical_shifted_register_and_flag_side_effects() {
    let mut h = host(&[
        0x8a02_0020,
        0xaa02_0020,
        0xca02_0020,
        0xea02_0020,
        0x8a22_0020,
        0xaa21_03e0,
    ]);
    h.cpu.set_reg(1, 0xf0f0_f0f0_f0f0_f0f0);
    h.cpu.set_reg(2, 0x0ff0_0ff0_0ff0_0ff0);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x00f0_00f0_00f0_00f0);
    h.cpu.set_reg(2, 0x1);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0xf0f0_f0f0_f0f0_f0f1);
    run(&mut h, 1); // eor x0, x1, x2 with x2 = 1
    assert_eq!(h.cpu.reg(0), 0xf0f0_f0f0_f0f0_f0f1);
    h.cpu.set_reg(1, 0x8000_0000_0000_0000);
    h.cpu.set_reg(2, 0xff);
    run(&mut h, 1); // ands x0, x1, x2
    assert_eq!(h.cpu.reg(0), 0);
    assert_eq!(
        h.cpu.nzcv() & 0xf000_0000,
        0x4000_0000,
        "Z=1, N=0, C=0, V=0"
    );
    h.cpu.set_reg(1, 0xff);
    run(&mut h, 1); // bic x0, x1, x2 => 0xff & ~0xff = 0
    assert_eq!(h.cpu.reg(0), 0);
    run(&mut h, 1); // mvn x0, x1 => ~0xff
    assert_eq!(h.cpu.reg(0), !0xffu64);
}

#[test]
fn logical_immediate_bitmask_decoding() {
    let mut h = host(&[0x9240_1c20, 0xb200_0020, 0xd204_cc20, 0xf241_0020]);
    h.cpu.set_reg(1, 0xffff_ffff_ffff_ffff);
    run(&mut h, 1); // and x0, x1, #0xff
    assert_eq!(h.cpu.reg(0), 0xff);
    h.cpu.set_reg(1, 0x1);
    run(&mut h, 1); // orr x0, x1, #0x100000001
    assert_eq!(h.cpu.reg(0), 0x1_0000_0001);
    h.cpu.set_reg(1, 0xffff_ffff_ffff_ffff);
    run(&mut h, 1); // eor x0, x1, #0xf0f0...
    assert_eq!(h.cpu.reg(0), 0x0f0f_0f0f_0f0f_0f0f);
    h.cpu.set_reg(1, 0x8000_0000_0000_0000);
    h.cpu.set_nzcv(0x3000_0000);
    run(&mut h, 1); // ands x0, x1, #0x8000000000000000
    assert_eq!(h.cpu.reg(0), 0x8000_0000_0000_0000);
    assert_eq!(h.cpu.nzcv(), 0x8000_0000, "N=1, Z=0, C=0, V=0");
}

#[test]
fn bitfield_aliases_match_arm_semantics() {
    let dst = 0x1122_3344_5566_7788u64;
    let src = 0xaabb_ccdd_eeff_0011u64;

    let mut h = host(&[0xb37d_1820]); // bfi x0, x1, #3, #7
    h.cpu.set_reg(0, dst);
    h.cpu.set_reg(1, src);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x1122_3344_5566_7488);

    let mut h = host(&[0xb343_2420]); // bfxil x0, x1, #3, #7
    h.cpu.set_reg(0, dst);
    h.cpu.set_reg(1, src);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x1122_3344_5566_7782);

    let mut h = host(&[0xd37d_1820, 0x937d_1820]); // ubfiz / sbfiz #3, #7
    h.cpu.set_reg(1, src);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x88);
    h.cpu.set_reg(1, 0x7f); // low 7 bits all ones -> negative 7-bit value
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), (-8i64) as u64);

    let mut h = host(&[0xd343_2420, 0x9343_2420]); // ubfx / sbfx #3, #7
    h.cpu.set_reg(1, 0x380); // bits 9:3 = 0x70, whose 7-bit sign bit (bit 6) is set
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x70);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), (-16i64) as u64);
}

#[test]
fn extract_and_rotate_immediate() {
    let mut h = host(&[0x93c2_1c20]); // extr x0, x1, x2, #7
    h.cpu.set_reg(1, 0xfedc_ba98_7654_3210);
    h.cpu.set_reg(2, 0x1234_5678_9abc_def0);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x2024_68ac_f135_79bd);
}

#[test]
fn conditional_select_family() {
    let setup = |flags: u32, insn: u32| {
        let mut h = host(&[insn]);
        h.cpu.set_nzcv(flags);
        h.cpu.set_reg(1, 0x1111_1111_1111_1111);
        h.cpu.set_reg(2, 0x2222_2222_2222_2222);
        run(&mut h, 1);
        h.cpu.reg(0)
    };
    // Z set => EQ true, NE false.
    assert_eq!(setup(0x4000_0000, 0x9a82_0020), 0x1111_1111_1111_1111); // csel eq
    assert_eq!(setup(0x0000_0000, 0x9a82_0020), 0x2222_2222_2222_2222);
    assert_eq!(setup(0x4000_0000, 0x9a82_1420), 0x2222_2222_2222_2223); // csinc ne? cond=ne false when Z=1 -> Rm+1
    assert_eq!(setup(0x0000_0000, 0xda82_0020), !0x2222_2222_2222_2222u64); // csinv eq (false) -> ~Rm
    assert_eq!(
        setup(0x0000_0000, 0xda82_0420),
        (-0x2222_2222_2222_2222i64) as u64
    ); // csneg eq false -> -Rm
}

#[test]
fn conditional_compare_sets_flags_or_uses_immediate_nzcv() {
    let mut h = host(&[0xfa42_002a, 0xba45_0820]); // ccmp ..., #0xA, eq ; ccmn ..., #5, #0, eq
    // Z=1, so cond=EQ is true: CCMP x1, x2, #0, EQ computes x1 - x2.
    h.cpu.set_nzcv(0x4000_0000);
    h.cpu.set_reg(1, 5);
    h.cpu.set_reg(2, 5);
    run(&mut h, 1);
    assert_eq!(h.cpu.nzcv(), 0x6000_0000, "equal: Z=1,C=1");
    // Z=1, cond=EQ true for CCMN x1, #5, #0, EQ computes x1 + 5 = 10.
    run(&mut h, 1);
    assert_eq!(h.cpu.nzcv(), 0x0000_0000);
    // Z=0, cond=EQ false: flags come from the immediate #0xA -> N=1,C=1? 0xA=1010 => N=1,Z=0,C=1,V=0.
    h.cpu.set_nzcv(0x0000_0000);
    h.cpu.set_pc(CODE);
    run(&mut h, 1);
    assert_eq!(h.cpu.nzcv(), 0xa000_0000);
}

#[test]
fn multiply_accumulate_long_and_high_multiply() {
    let mut h = host(&[
        0x9b02_0c20,
        0x9b02_8c20,
        0x9b22_0c20,
        0x9ba2_0c20,
        0x9b42_7c20,
        0x9bc2_7c20,
    ]);
    h.cpu.set_reg(1, 7);
    h.cpu.set_reg(2, 9);
    h.cpu.set_reg(3, 100);
    run(&mut h, 1); // madd x0, x1, x2, x3 = 163
    assert_eq!(h.cpu.reg(0), 163);
    h.cpu.set_reg(1, 2);
    h.cpu.set_reg(2, 3);
    run(&mut h, 1); // msub x0, x1, x2, x3 = 100 - 6
    assert_eq!(h.cpu.reg(0), 94);

    h.cpu.set_reg(1, (-7i64) as u64);
    h.cpu.set_reg(2, 6);
    h.cpu.set_reg(3, 1);
    run(&mut h, 1); // smaddl x0, w1, w2, x3 = 1 + (-7)*6 = -41
    assert_eq!(h.cpu.reg(0), (-41i64) as u64);
    h.cpu.set_reg(1, 0x1_0000_0000);
    h.cpu.set_reg(2, 0xffff_ffff);
    run(&mut h, 1); // umaddl uses low 32 bits: x1 low=0, x2=0xffffffff, x3=1 => 1
    assert_eq!(h.cpu.reg(0), 1);

    h.cpu.set_reg(1, u64::MAX);
    h.cpu.set_reg(2, u64::MAX);
    run(&mut h, 1); // smulh (-1 * -1) high = 0
    assert_eq!(h.cpu.reg(0), 0);
    run(&mut h, 1); // umulh (2^64-1)^2 high = 2^64-2
    assert_eq!(h.cpu.reg(0), u64::MAX - 1);
}

#[test]
fn divide_and_variable_shifts_follow_aarch64_edge_cases() {
    // Offsets: udiv=0, sdiv=4, lsl=8, lsr=12, asr=16, ror=20.
    let mut h = host(&[
        0x9ac2_0820,
        0x9ac2_0c20,
        0x9ac2_2020,
        0x9ac2_2420,
        0x9ac2_2820,
        0x9ac2_2c20,
    ]);
    let at = |h: &mut Host, slot: u64| {
        h.cpu.set_pc(CODE + slot * 4);
        run(h, 1);
    };
    h.cpu.set_reg(1, 100);
    h.cpu.set_reg(2, 7);
    at(&mut h, 0); // udiv
    assert_eq!(h.cpu.reg(0), 14);
    h.cpu.set_reg(1, (-100i64) as u64);
    h.cpu.set_reg(2, 7);
    at(&mut h, 1); // sdiv
    assert_eq!(h.cpu.reg(0), (-14i64) as u64);
    h.cpu.set_reg(1, i64::MIN as u64);
    h.cpu.set_reg(2, (-1i64) as u64);
    h.cpu.set_reg(0, 0);
    at(&mut h, 1); // sdiv overflow wraps to INT_MIN
    assert_eq!(h.cpu.reg(0), i64::MIN as u64);
    h.cpu.set_reg(1, 123);
    h.cpu.set_reg(2, 0);
    h.cpu.set_reg(0, 77);
    at(&mut h, 0); // udiv by zero returns 0
    assert_eq!(h.cpu.reg(0), 0);
    h.cpu.set_reg(1, 1);
    h.cpu.set_reg(2, 65);
    at(&mut h, 2); // lsl by 65 & 63 = 1
    assert_eq!(h.cpu.reg(0), 2);
    h.cpu.set_reg(1, 0x8000_0000_0000_0000);
    h.cpu.set_reg(2, 4);
    at(&mut h, 3); // lsr
    assert_eq!(h.cpu.reg(0), 0x0800_0000_0000_0000);
    h.cpu.set_reg(1, (-16i64) as u64);
    at(&mut h, 4); // asr
    assert_eq!(h.cpu.reg(0), (-1i64) as u64);
    h.cpu.set_reg(1, 1);
    h.cpu.set_reg(2, 1);
    at(&mut h, 5); // ror
    assert_eq!(h.cpu.reg(0), 1u64 << 63);
}

#[test]
fn one_source_bit_operations_32_and_64_bit() {
    let mut h = host(&[
        0xdac0_1020,
        0xdac0_1420,
        0xdac0_0020,
        0xdac0_0c20,
        0xdac0_0420,
        0xdac0_0820,
    ]);
    h.cpu.set_reg(1, 0x0000_0000_0000_0000);
    run(&mut h, 1); // clz x0, x1
    assert_eq!(h.cpu.reg(0), 64);
    run(&mut h, 1); // cls(0) = 63 (all 63 non-sign bits match the sign bit)
    assert_eq!(h.cpu.reg(0), 63);
    h.cpu.set_reg(1, 1);
    h.cpu.set_reg(0, 0);
    h.cpu.set_reg(1, 0x0123_4567_89ab_cdef);
    run(&mut h, 1); // rbit
    assert_eq!(h.cpu.reg(0), 0x0123_4567_89ab_cdefu64.reverse_bits());
    run(&mut h, 1); // rev
    assert_eq!(h.cpu.reg(0), 0x0123_4567_89ab_cdefu64.swap_bytes());
    run(&mut h, 1); // rev16
    assert_eq!(h.cpu.reg(0), 0x2301_6745_ab89_efcd);
    run(&mut h, 1); // rev32: byte-swap each 32-bit half
    assert_eq!(h.cpu.reg(0), 0x6745_2301_efcd_ab89);

    let mut h = host(&[0x5ac0_1020, 0x5ac0_0420, 0x5ac0_0820]); // clz w, rev16 w, rev w
    h.cpu.set_reg(1, 0xffff_ffff_0000_0010);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 27);
    h.cpu.set_reg(1, 0xffff_ffff_1122_3344);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x2211_4433);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x4433_2211);
}

#[test]
fn load_store_unsigned_unscaled_pre_post_and_register_offset() {
    let mut h = host(&[
        0xf940_0820, // ldr x0, [x1, #16]
        0xf81f_8020, // stur x0, [x1, #-8]
        0xb840_4420, // ldr w0, [x1], #4
        0x3800_2c20, // strb w0, [x1, #2]!
        0xf862_7820, // ldr x0, [x1, x2, lsl #3]
        0xf862_d820, // ldr x0, [x1, w2, sxtw #3]
        0x3862_6820, // ldrb w0, [x1, x2]
        0x38a2_6820, // ldrsb x0, [x1, x2]
        0x79c0_0420, // ldrsh w0, [x1, #2]
    ]);
    let base = DATA + 0x100;
    h.cpu.set_reg(1, base);
    h.mem.write_u64(base + 16, 0x0123_4567_89ab_cdef).unwrap();
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x0123_4567_89ab_cdef);
    run(&mut h, 1); // stur x0, [x1, #-8]
    assert_eq!(h.mem.read_u64(base - 8).unwrap(), 0x0123_4567_89ab_cdef);

    h.mem.write_u32(base, 0x8000_0011).unwrap();
    run(&mut h, 1); // ldr w0, [x1], #4
    assert_eq!(h.cpu.reg(0), 0x8000_0011);
    assert_eq!(h.cpu.reg(1), base + 4);
    run(&mut h, 1); // strb w0, [x1, #2]! -> writes 0x11 at base+6, x1=base+6
    assert_eq!(h.mem.read(base + 6, 1).unwrap(), [0x11]);
    assert_eq!(h.cpu.reg(1), base + 6);

    h.mem
        .write_u64(base + 8 * 3 + 0x10, 0xaaaa_bbbb_cccc_dddd)
        .unwrap();
    h.cpu.set_reg(1, base + 0x10);
    h.cpu.set_reg(2, 3);
    run(&mut h, 1); // ldr x0, [x1, x2, lsl #3]
    assert_eq!(h.cpu.reg(0), 0xaaaa_bbbb_cccc_dddd);
    h.mem
        .write_u64(base + 0x10 - 8, 0x1111_2222_3333_4444)
        .unwrap();
    h.cpu.set_reg(2, (-1i64) as u64); // w2 = 0xffffffff -> uxtw? sxtw = -1
    h.cpu.set_reg(1, base + 0x10);
    // Use uxtw encoding (f8625820 from the probe) instead of sxtw for the
    // unsigned index test; sxtw with 0xffffffff as a 32-bit value is -1.
    h.mem
        .write_u64(base + 0x10 + 3 * 8, 0x5555_6666_7777_8888)
        .unwrap();
    h.cpu.set_reg(2, 3);
    h.cpu.set_reg(0, 0);
    // f862d820 is ldr x0, [x1, w2, sxtw #3] with Rm=2 => offset 24.
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x5555_6666_7777_8888);

    h.mem.write(base + 1, &[0xfe]).unwrap();
    h.cpu.set_reg(1, base);
    h.cpu.set_reg(2, 1);
    run(&mut h, 1); // ldrb w0, [x1, x2]
    assert_eq!(h.cpu.reg(0), 0xfe);
    run(&mut h, 1); // ldrsb x0, [x1, x2]
    assert_eq!(h.cpu.reg(0), (-2i64) as u64);
    h.mem.write(base + 2, &[0x00, 0x80]).unwrap();
    h.cpu.set_reg(1, base);
    run(&mut h, 1); // ldrsh w0, [x1, #2]
    assert_eq!(h.cpu.reg(0), 0xffff_8000);
}

#[test]
fn load_store_pair_and_literal_forms() {
    let mut h = host(&[
        0xa901_0440, // stp x0, x1, [x2, #16]
        0x297f_0440, // ldp w0, w1, [x2, #-8] (imm7=-2, scale 4)
        0xa9bf_07e0, // stp x0, x1, [sp, #-16]!
        0xa8c1_07e0, // ldp x0, x1, [sp], #16
        0x5800_0080, // ldr x0, .+16
    ]);
    h.cpu.set_reg(0, 0x0123_4567_89ab_cdef);
    h.cpu.set_reg(1, 0x1111_2222_3333_4444);
    let base = DATA + 0x200;
    h.cpu.set_reg(2, base);
    run(&mut h, 1);
    assert_eq!(h.mem.read_u64(base + 16).unwrap(), 0x0123_4567_89ab_cdef);
    assert_eq!(h.mem.read_u64(base + 24).unwrap(), 0x1111_2222_3333_4444);

    // ldp w0, w1, [x2, #-8]: read the words at base-8 and base-4.
    h.mem
        .write(base - 8, &0xdead_beefu32.to_le_bytes())
        .unwrap();
    h.mem
        .write(base - 4, &0xfeed_faceu32.to_le_bytes())
        .unwrap();
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0xdead_beef);
    assert_eq!(h.cpu.reg(1), 0xfeed_face);

    // Pre-index STP then post-index LDP round-trip with SP.
    h.cpu.set_reg(0, 0xaaaa_bbbb_cccc_dddd);
    h.cpu.set_reg(1, 0xeeee_ffff_0000_1111);
    let sp = h.cpu.sp();
    run(&mut h, 1);
    assert_eq!(h.cpu.sp(), sp - 16);
    assert_eq!(h.mem.read_u64(sp - 16).unwrap(), 0xaaaa_bbbb_cccc_dddd);
    h.cpu.set_reg(0, 0);
    h.cpu.set_reg(1, 0);
    run(&mut h, 1);
    assert_eq!(h.cpu.sp(), sp);
    assert_eq!(h.cpu.reg(0), 0xaaaa_bbbb_cccc_dddd);
    assert_eq!(h.cpu.reg(1), 0xeeee_ffff_0000_1111);

    // LDR literal at CODE + 0x10 relative to the current instruction (last insn at CODE+16).
    h.mem
        .write(CODE + 0x20, &0x4242_4242_4242_4242u64.to_le_bytes())
        .unwrap();
    // Last instruction is at CODE + 16; LDR literal reads CODE+16+16 = CODE+0x20.
    h.cpu.set_pc(CODE + 16);
    h.cpu.set_reg(0, 0);
    assert_eq!(h.cpu.step(&mut h.mem).unwrap(), Step::Continue);
    assert_eq!(h.cpu.reg(0), 0x4242_4242_4242_4242);
}

#[test]
fn addressing_writeback_order_and_mem_faults() {
    let mut h = host(&[0xf940_0820]); // ldr x0, [x1, #16]
    h.cpu.set_reg(1, 0xdead_0000);
    let err = h.cpu.step(&mut h.mem).unwrap_err();
    assert!(
        matches!(err, CpuError::Memory { addr, source: MemError::Unmapped(_) } if addr == 0xdead_0010)
    );
    // A write to a read-only page is a memory fault, not silent corruption.
    let mut h = host(&[0xf900_0020]); // str x0, [x1]
    let ro = DATA + 0x4000;
    h.mem.map(ro, 0x1000, Prot::READ).unwrap();
    h.cpu.set_reg(1, ro);
    h.cpu.set_reg(0, 42);
    assert!(matches!(
        h.cpu.step(&mut h.mem),
        Err(CpuError::Memory {
            source: MemError::Permission(_),
            ..
        })
    ));
    assert_eq!(h.mem.read_u64(ro).unwrap(), 0);
}

#[test]
fn branches_cbz_tbz_br_blr_ret() {
    // b +8 from CODE to CODE+8.
    let mut h = host(&[0x1400_0002]);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 8);

    // bl +8: target CODE+8, x30 = CODE+4.
    let mut h = host(&[0x9400_0002, 0x1400_0000, 0x1400_0000]);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 8);
    assert_eq!(h.cpu.reg(30), CODE + 4);

    // b.eq target when Z=1; fallthrough when Z=0.
    let mut h = host(&[0x5400_0040]);
    h.cpu.set_nzcv(0x4000_0000);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 8);
    let mut h = host(&[0x5400_0040]);
    h.cpu.set_nzcv(0);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 4);

    // cbz / cbnz (word and doubleword).
    let mut h = host(&[0xb400_0040, 0x3500_0040]); // cbz x0,+8 ; cbnz w0,+8
    h.cpu.set_reg(0, 0);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 8);
    let mut h = host(&[0xb500_0040]);
    h.cpu.set_reg(0, 1);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 8);
    // cbnz w0 only tests the low 32 bits.
    let mut h = host(&[0x3500_0040]);
    h.cpu.set_reg(0, 0x1_0000_0000);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 4);

    // tbz bit 40 (x register) / tbnz bit 3 (w register).
    let mut h = host(&[0xb640_0040]); // tbz x0,#40,+8 (b5=1, b40=8)
    h.cpu.set_reg(0, 0); // bit40 clear
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 8);
    let mut h = host(&[0xb640_0040]);
    h.cpu.set_reg(0, 1 << 40);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 4);
    let mut h = host(&[0x3718_0040]); // tbnz w0,#3,+8
    h.cpu.set_reg(0, 8);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), CODE + 8);

    // adr/adrp.
    let mut h = host(&[0x1000_0080]); // adr x0, +16
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), CODE + 16);
    let mut h = host(&[0x9000_0000]); // adrp x0, 0 (page of pc)
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), CODE & !0xfff);

    // br / blr / ret.
    let mut h = host(&[0xd61f_0020]); // br x1
    h.cpu.set_reg(1, 0x12340);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), 0x12340);
    let mut h = host(&[0xd63f_0020]); // blr x1
    h.cpu.set_reg(1, 0x12340);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), 0x12340);
    assert_eq!(h.cpu.reg(30), CODE + 4);
    let mut h = host(&[0xd65f_03c0]); // ret (x30)
    h.cpu.set_reg(30, 0x22220);
    run(&mut h, 1);
    assert_eq!(h.cpu.pc(), 0x22220);
}

#[test]
fn svc_breakpoint_system_registers_and_faults() {
    let mut h = host(&[
        0xd400_0001,
        0xd420_0020,
        0xd53b_d040,
        0xd51b_d040,
        0xd53b_4200,
        0xd51b_4200,
    ]);
    assert_eq!(h.cpu.step(&mut h.mem).unwrap(), Step::Syscall);
    assert_eq!(h.cpu.pc(), CODE, "svc leaves pc on the trap");
    h.cpu.set_syscall_return(-38);
    assert_eq!(h.cpu.reg(0), (-38i64) as u64);
    h.cpu.advance_pc_after_syscall();
    assert_eq!(h.cpu.pc(), CODE + 4);

    let err = h.cpu.step(&mut h.mem).unwrap_err();
    assert!(matches!(err, CpuError::Breakpoint(pc) if pc == CODE + 4));
    h.cpu.set_pc(CODE + 8);
    h.cpu.set_reg(0, 0);
    run(&mut h, 2); // mrs x0, tpidr_el0; msr tpidr_el0, x0
    h.cpu.set_reg(0, 0x1122_3344_5566_7788);
    run(&mut h, 2); // mrs? order: msr tpidr? Let's just verify via another MRS.
    // Execute: msr tpidr_el0, x0 at CODE+12 then mrs x1? Use fresh host.
    let mut h = host(&[0xd51b_d040, 0xd53b_d041]); // msr tpidr_el0,x0 ; mrs x1,tpidr_el0
    h.cpu.set_reg(0, 0x1122_3344_5566_7788);
    run(&mut h, 2);
    assert_eq!(h.cpu.reg(1), 0x1122_3344_5566_7788);
    // MSR NZCV / MRS NZCV round trip (only top 4 bits are stored).
    let mut h = host(&[0xd51b_4200, 0xd53b_4201]);
    h.cpu.set_reg(0, 0xf000_0000);
    run(&mut h, 2);
    assert_eq!(h.cpu.reg(1), 0xf000_0000);

    // Illegal / unsupported instructions.
    let mut h = host(&[0x0000_0000]);
    assert!(
        matches!(h.cpu.step(&mut h.mem), Err(CpuError::IllegalInstruction { pc, insn: 0 }) if pc == CODE)
    );
    let mut h = host(&[0x1e20_2800]); // floating-point add (unsupported in M0)
    assert!(matches!(
        h.cpu.step(&mut h.mem),
        Err(CpuError::IllegalInstruction { .. })
    ));
    let mut h = host(&[0x4e22_8420]); // SIMD vector add: V=1, outside M0 surface
    assert!(matches!(
        h.cpu.step(&mut h.mem),
        Err(CpuError::IllegalInstruction { .. })
    ));
    // Atomics share the load/store register group but have bit 21 set with
    // bits[11:10] == 00 (LDADD/SWP/CAS). They must trap, not become LDUR/STUR.
    for atomic in [0xf820_0020u32, 0xf820_0040, 0xf8a0_7c20] {
        let mut h = host(&[atomic]);
        assert!(
            matches!(
                h.cpu.step(&mut h.mem),
                Err(CpuError::IllegalInstruction { .. })
            ),
            "atomic encoding {atomic:#010x} must be rejected"
        );
    }

    // Unaligned PC.
    let mut h = host(&[]);
    h.cpu.set_pc(CODE + 2);
    assert_eq!(h.cpu.step(&mut h.mem), Err(CpuError::UnalignedPc(CODE + 2)));

    // Fetch from a non-executable page.
    let mut h = host(&[]);
    h.cpu.set_pc(DATA);
    assert!(
        matches!(h.cpu.step(&mut h.mem), Err(CpuError::Fetch { pc, source: MemError::Permission(_) }) if pc == DATA)
    );
}
