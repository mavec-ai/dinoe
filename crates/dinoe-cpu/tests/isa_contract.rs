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
    let mut h = host(&[0x04a0_0000]); // SVE encoding: outside the M1 surface
    assert!(matches!(
        h.cpu.step(&mut h.mem),
        Err(CpuError::IllegalInstruction { .. })
    ));
    let mut h = host(&[0x1e28_4000]); // FRINTN: not in the M1 FP subset yet
    assert!(matches!(
        h.cpu.step(&mut h.mem),
        Err(CpuError::IllegalInstruction { .. })
    ));
    // LSE atomic opcodes above SWP (opc 9..15) are unallocated and must trap.
    let mut h = host(&[0xf820_9041]); // LDADD-space with opc == 9
    assert!(matches!(
        h.cpu.step(&mut h.mem),
        Err(CpuError::IllegalInstruction { .. })
    ));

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

#[test]
fn exclusive_loads_stores_lse_atomics_and_barriers() {
    // ldxr x0,[x1]; stlxr w2,x3,[x1]; ldadd x0,x1,[x2]; swp x0,x1,[x2];
    // cas x0,x1,[x2]; casal x0,x1,[x2]; stlrb wzr,[x8]; ldar x0,[x1]
    let mut h = host(&[
        0xc85f_7c20,
        0xc802_fc23,
        0xf821_0040,
        0xf821_8040,
        0xc8a0_7c41,
        0xc8e0_fc41,
        0x089f_fd1f,
        0xc8df_fc20,
    ]);
    let addr = DATA + 0x100;
    h.mem.write_u64(addr, 0x1122_3344_5566_7788).unwrap();
    h.cpu.set_reg(1, addr);
    run(&mut h, 1); // ldxr x0, [x1]
    assert_eq!(h.cpu.reg(0), 0x1122_3344_5566_7788);

    h.cpu.set_reg(3, 0xaabb_ccdd_eeff_0011);
    run(&mut h, 1); // stlxr w2, x3, [x1] -> succeeds with status 0
    assert_eq!(h.cpu.reg(2), 0);
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0xaabb_ccdd_eeff_0011);

    h.cpu.set_reg(2, addr);
    h.cpu.set_reg(1, 5);
    run(&mut h, 1); // ldadd x0, x1, [x2]: return old, add 5
    assert_eq!(h.cpu.reg(0), 0xaabb_ccdd_eeff_0011);
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0xaabb_ccdd_eeff_0016);

    h.cpu.set_reg(1, 0x55);
    run(&mut h, 1); // swp x0, x1, [x2]: return old, store 0x55
    assert_eq!(h.cpu.reg(0), 0xaabb_ccdd_eeff_0016);
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0x55);

    h.cpu.set_reg(0, 0x55); // expected
    h.cpu.set_reg(1, 0x77); // new value
    run(&mut h, 1); // cas x0, x1, [x2]: match -> store 0x77, x0 = old 0x55
    assert_eq!(h.cpu.reg(0), 0x55);
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0x77);

    h.cpu.set_reg(0, 0x55); // expected (stale)
    h.cpu.set_reg(1, 0x99); // new value
    run(&mut h, 1); // casal x0, x1, [x2]: mismatch -> no store, x0 = old 0x77
    assert_eq!(h.cpu.reg(0), 0x77);
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0x77);

    h.cpu.set_reg(8, addr + 1);
    run(&mut h, 1); // stlrb wzr, [x8]: zero byte 1
    assert_eq!(h.mem.read_u64(addr).unwrap() & 0xff00, 0);
    h.cpu.set_reg(1, addr);
    run(&mut h, 1); // ldar x0, [x1]
    assert_eq!(h.cpu.reg(0), 0x77);

    // Pair exclusive: ldxp x0,x4,[x1] then stxp w2,x0,x4,[x1].
    let mut h = host(&[0xc87f_1020, 0xc822_1020]);
    h.mem.write_u64(addr, 0x1111).unwrap();
    h.mem.write_u64(addr + 8, 0x2222).unwrap();
    h.cpu.set_reg(1, addr);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x1111);
    assert_eq!(h.cpu.reg(4), 0x2222);
    h.cpu.set_reg(0, 0xaaaa);
    h.cpu.set_reg(4, 0xbbbb);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(2), 0);
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0xaaaa);
    assert_eq!(h.mem.read_u64(addr + 8).unwrap(), 0xbbbb);

    // dmb ish, isb, clrex retire without changing registers.
    let mut h = host(&[0xd503_3bbf, 0xd503_3fdf, 0xd503_3f5f]);
    h.cpu.set_reg(5, 123);
    run(&mut h, 3);
    assert_eq!(h.cpu.reg(5), 123);
    assert_eq!(h.cpu.pc(), CODE + 12);
}

fn set_v(h: &mut Host, idx: usize, bytes: [u8; 16]) {
    let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let hi = u64::from_le_bytes(bytes[8..].try_into().unwrap());
    h.cpu.set_vreg(idx, [lo, hi]);
}

fn get_v(h: &Host, idx: usize) -> [u8; 16] {
    let [lo, hi] = h.cpu.vreg(idx);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..].copy_from_slice(&hi.to_le_bytes());
    out
}

#[test]
fn simd_load_store_q_d_s_pair_and_literal() {
    // str q0,[x1]; ldr q1,[x1]; stp q0,q1,[sp,#-32]!; ldp q2,q3,[sp],#32
    let mut h = host(&[0x3d80_0020, 0x3dc0_0021, 0xadbf_07e0, 0xacc1_0fe2]);
    let v0 = [0x11u8; 16];
    let base = DATA + 0x100;
    h.cpu.set_reg(1, base);
    set_v(&mut h, 0, v0);
    run(&mut h, 1); // str q0,[x1]
    assert_eq!(h.mem.read(base, 16).unwrap(), v0);
    run(&mut h, 1); // ldr q1,[x1]
    assert_eq!(get_v(&h, 1), v0);

    let sp = h.cpu.sp();
    let v1: [u8; 16] = std::array::from_fn(|i| (0xa0 + i) as u8);
    set_v(&mut h, 1, v1);
    run(&mut h, 1); // stp q0,q1,[sp,#-32]!
    assert_eq!(h.cpu.sp(), sp - 32);
    assert_eq!(h.mem.read(sp - 32, 16).unwrap(), v0);
    assert_eq!(h.mem.read(sp - 16, 16).unwrap(), v1);
    set_v(&mut h, 2, [0; 16]);
    set_v(&mut h, 3, [0; 16]);
    run(&mut h, 1); // ldp q2,q3,[sp],#32
    assert_eq!(h.cpu.sp(), sp);
    assert_eq!(get_v(&h, 2), v0);
    assert_eq!(get_v(&h, 3), v1);

    // Stores of D and loads of S zero the unused upper bytes of the V register.
    let mut h = host(&[0xfd00_0020, 0xfd40_0021, 0xbd40_0022]);
    let base = DATA + 0x200;
    h.cpu.set_reg(1, base);
    let v0: [u8; 16] = std::array::from_fn(|i| (i + 1) as u8);
    set_v(&mut h, 0, v0);
    run(&mut h, 1); // str d0,[x1] writes 8 bytes
    assert_eq!(h.mem.read(base, 8).unwrap(), &v0[..8]);
    set_v(&mut h, 1, [0xff; 16]);
    run(&mut h, 1); // ldr d1,[x1] zeroes upper 64 bits
    let loaded = get_v(&h, 1);
    assert_eq!(&loaded[..8], &v0[..8]);
    assert_eq!(&loaded[8..], &[0u8; 8]);
    h.mem.write(base + 4, &[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();
    run(&mut h, 1); // ldr s2,[x1] (imm12=0 -> base)
    let loaded2 = get_v(&h, 2);
    assert_eq!(&loaded2[..4], &v0[..4]);
    assert_eq!(&loaded2[4..], &[0u8; 12]);
}

#[test]
fn simd_immediates_dup_logical_ext_cnt() {
    // movi v0.4s,#0x12; movi v0.16b,#0x3f; movi v0.2d,#0;
    // movi v0.2d,#0xff00ff00ff00ff00; fmov v0.2d,#1.0; fmov d0,#1.0
    let mut h = host(&[
        0x4f00_0640,
        0x4f01_e7e0,
        0x6f00_e400,
        0x6f05_e540,
        0x6f03_f600,
        0x1e6e_1000,
    ]);
    run(&mut h, 1);
    let mut exp = [0u8; 16];
    for chunk in exp.chunks_mut(4) {
        chunk.copy_from_slice(&0x12u32.to_le_bytes());
    }
    assert_eq!(get_v(&h, 0), exp);
    run(&mut h, 1);
    assert_eq!(get_v(&h, 0), [0x3f; 16]);
    run(&mut h, 1);
    assert_eq!(get_v(&h, 0), [0u8; 16]);
    run(&mut h, 1);
    let mut exp = [0u8; 16];
    exp[..8].copy_from_slice(&0xff00_ff00_ff00_ff00u64.to_le_bytes());
    exp[8..].copy_from_slice(&0xff00_ff00_ff00_ff00u64.to_le_bytes());
    assert_eq!(get_v(&h, 0), exp);
    run(&mut h, 1); // fmov v0.2d,#1.0
    let one = 1.0f64.to_bits().to_le_bytes();
    assert_eq!(&get_v(&h, 0)[..8], &one);
    assert_eq!(&get_v(&h, 0)[8..], &one);
    run(&mut h, 1); // fmov d0,#1.0 (scalar)
    assert_eq!(&get_v(&h, 0)[..8], &one);
    assert_eq!(&get_v(&h, 0)[8..], &[0u8; 8]);

    // dup v0.16b, w1; and v0.16b, v1.16b, v2.16b; ext v0.16b, v1, v2, #3; cnt v0.16b, v1.16b
    let mut h = host(&[0x4e01_0c20, 0x4e22_1c20, 0x6e02_1820, 0x4e20_5820]);
    h.cpu.set_reg(1, 0xabcd_ef12);
    run(&mut h, 1);
    assert_eq!(get_v(&h, 0), [0x12; 16]);
    let v1 = [0xf0u8; 16];
    let v2 = [0x0fu8; 16];
    set_v(&mut h, 1, v1);
    set_v(&mut h, 2, v2);
    run(&mut h, 1); // and -> 0
    assert_eq!(get_v(&h, 0), [0u8; 16]);
    let v1: [u8; 16] = std::array::from_fn(|i| i as u8);
    let v2: [u8; 16] = std::array::from_fn(|i| (100 + i) as u8);
    set_v(&mut h, 1, v1);
    set_v(&mut h, 2, v2);
    run(&mut h, 1); // ext #3
    let expected: [u8; 16] = std::array::from_fn(|i| {
        let combined_idx = 3 + i;
        if combined_idx < 16 {
            v1[combined_idx]
        } else {
            v2[combined_idx - 16]
        }
    });
    assert_eq!(get_v(&h, 0), expected);
    set_v(
        &mut h,
        1,
        [0, 1, 3, 7, 15, 31, 63, 127, 255, 0x55, 0xaa, 0, 0, 0, 0, 0],
    );
    run(&mut h, 1); // cnt
    assert_eq!(&get_v(&h, 0)[..11], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 4, 4]);
    assert_eq!(&get_v(&h, 0)[11..], &[0, 0, 0, 0, 0]);

    // dup v0.16b, v1.b[3]
    let mut h = host(&[0x4e07_0420]);
    let v1: [u8; 16] = std::array::from_fn(|i| (i * 3) as u8);
    set_v(&mut h, 1, v1);
    run(&mut h, 1);
    assert_eq!(get_v(&h, 0), [v1[3]; 16]);
}

#[test]
fn simd_reductions_permutes_widening_and_compare() {
    // uaddlp v0.8h,v1.16b; uadalp v0.8h,v1.16b; addv b0,v1.16b
    let mut h = host(&[0x6e20_2820, 0x6e20_6820, 0x4e31_b820]);
    let v1: [u8; 16] = std::array::from_fn(|i| (i + 1) as u8);
    set_v(&mut h, 1, v1);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    for j in 0..8 {
        let sum = u16::from(v1[2 * j]) + u16::from(v1[2 * j + 1]);
        assert_eq!(u16::from_le_bytes([out[2 * j], out[2 * j + 1]]), sum);
    }
    run(&mut h, 1); // accumulate again -> doubled, upper 64 zero
    let out = get_v(&h, 0);
    for j in 0..8 {
        let sum = u16::from(v1[2 * j]) + u16::from(v1[2 * j + 1]);
        assert_eq!(u16::from_le_bytes([out[2 * j], out[2 * j + 1]]), sum * 2);
    }
    run(&mut h, 1); // addv b0, v1.16b -> sum 136 in byte 0, rest zero
    assert_eq!(
        get_v(&h, 0),
        [136, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );

    // xtn v0.8b,v1.8h; uzp1 v0.4s,v1.4s,v2.4s; zip1 v0.4s; trn1 v0.4s
    let mut h = host(&[0x0e21_2820, 0x4e82_1820, 0x4e82_3820, 0x4e82_2820]);
    h.cpu.set_reg(1, 0);
    // halfwords [0x0102, 0x0304, 0x0506, 0x0708, 0x1112, ...]
    let mut v1 = [0u8; 16];
    for i in 0..8u16 {
        let hw = (i + 1) * 0x0202;
        v1[2 * i as usize..2 * i as usize + 2].copy_from_slice(&hw.to_le_bytes());
    }
    set_v(&mut h, 1, v1);
    run(&mut h, 1); // xtn
    let out = get_v(&h, 0);
    assert_eq!(&out[..8], &[0x02, 0x04, 0x06, 0x08, 0x0a, 0x0c, 0x0e, 0x10]);
    assert_eq!(&out[8..], &[0u8; 8]);

    // UZP1/ZIP1/TRN1 on 4S vectors.
    let lanes = |vals: [u32; 4]| -> [u8; 16] {
        let mut b = [0u8; 16];
        for (i, v) in vals.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    };
    let n = lanes([10, 11, 12, 13]);
    let m = lanes([20, 21, 22, 23]);
    let read4 = |bytes: [u8; 16]| -> [u32; 4] {
        std::array::from_fn(|i| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
    };
    set_v(&mut h, 1, n);
    set_v(&mut h, 2, m);
    // uzp1 v0.4s, v1.4s, v2.4s (0x4e825820? our encoder has Q=1,size=10,Rm=2: base 0x4e025820 | (2<<16)=0x4e225820? Wait sample had rm=2, rn=1 -> 0x4e021820 was 16b with rm=2? Let's construct explicitly below.)
    // Use the exact encodings from the probe: rm=2, rn=1, rd=0, Q=1:
    // uzp1 v0.16b: 0x4e021820; zip1: 0x4e023820; trn1: 0x4e022820.
    // For 4S with rm=2: add (2<<16)=0x20000 and size=10 (bit23)=0x800000.
    let uzp1 = 0x4e82_1820u32;
    let zip1 = 0x4e82_3820u32;
    let trn1 = 0x4e82_2820u32;
    let mut h = host(&[uzp1, zip1, trn1]);
    set_v(&mut h, 1, n);
    set_v(&mut h, 2, m);
    run(&mut h, 1); // uzp1: even elements of v1 then even elements of v2
    assert_eq!(read4(get_v(&h, 0)), [10, 12, 20, 22]);
    run(&mut h, 1); // zip1: interleave low halves
    assert_eq!(read4(get_v(&h, 0)), [10, 20, 11, 21]);
    run(&mut h, 1); // trn1: n0,m0,n2,m2
    assert_eq!(read4(get_v(&h, 0)), [10, 20, 12, 22]);

    // ushll v0.8h,v1.8b,#1; umull v0.8h,v1.8b,v2.8b
    let mut h = host(&[0x2f09_a420, 0x2e22_c020]);
    let v1 = [1u8, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
    let v2 = [10u8, 10, 10, 10, 10, 10, 10, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    set_v(&mut h, 1, v1);
    set_v(&mut h, 2, v2);
    run(&mut h, 1); // ushll #1
    let out = get_v(&h, 0);
    for i in 0..8 {
        let v = u16::from_le_bytes([out[2 * i], out[2 * i + 1]]);
        assert_eq!(v, u16::from(v1[i]) << 1);
    }
    run(&mut h, 1); // umull
    let out = get_v(&h, 0);
    for i in 0..8 {
        let v = u16::from_le_bytes([out[2 * i], out[2 * i + 1]]);
        assert_eq!(v, u16::from(v1[i]) * u16::from(v2[i]));
    }

    // add v0.16b,v1.16b,v2.16b; sub v0.16b; cmhi v0.16b,v1,v2
    let mut h = host(&[0x4e22_8420, 0x6e22_8420, 0x6e22_3420]);
    let n: [u8; 16] = std::array::from_fn(|i| (i as u8) * 10);
    let m: [u8; 16] = [5u8; 16];
    set_v(&mut h, 1, n);
    set_v(&mut h, 2, m);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    for i in 0..16 {
        assert_eq!(out[i], n[i].wrapping_add(m[i]));
    }
    run(&mut h, 1);
    let out = get_v(&h, 0);
    for i in 0..16 {
        assert_eq!(out[i], n[i].wrapping_sub(m[i]));
    }
    run(&mut h, 1);
    let out = get_v(&h, 0);
    for i in 0..16 {
        assert_eq!(out[i], if n[i] > m[i] { 0xff } else { 0x00 });
    }
}

#[test]
fn simd_fmov_lane_moves() {
    // mov x1,v0.d[1]; fmov v0.d[1],x3; fmov x1,v0.d[1]; mov v1.d[1],x2
    let mut h = host(&[0x4e18_3c01, 0x9eaf_0060, 0x9eae_0001, 0x4e18_1c41]);
    h.cpu
        .set_vreg(0, [0x1111_2222_3333_4444, 0x5555_6666_7777_8888]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(1), 0x5555_6666_7777_8888);
    h.cpu.set_reg(3, 0xaaaa_bbbb_cccc_dddd);
    run(&mut h, 1); // fmov v0.d[1], x3
    assert_eq!(
        h.cpu.vreg(0),
        [0x1111_2222_3333_4444, 0xaaaa_bbbb_cccc_dddd]
    );
    run(&mut h, 1); // fmov x1, v0.d[1]
    assert_eq!(h.cpu.reg(1), 0xaaaa_bbbb_cccc_dddd);
    h.cpu.set_vreg(1, [0, 0]);
    h.cpu.set_reg(2, 0x1234);
    run(&mut h, 1); // mov v1.d[1], x2
    assert_eq!(h.cpu.vreg(1), [0, 0x1234]);
}

#[test]
fn scalar_fp_arithmetic_compare_convert() {
    // fadd d0,d1,d2; fsub d0,d1,d2; fmul s0,s1,s2 (0x1e220820); fdiv d0,d1,d2
    let mut h = host(&[0x1e62_2820, 0x1e62_3820, 0x1e22_0820, 0x1e62_1820]);
    h.cpu.set_vreg(1, [1.5f64.to_bits(), 0]);
    h.cpu.set_vreg(2, [2.25f64.to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 3.75);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), -0.75);
    h.cpu.set_vreg(1, [u64::from(2.0f32.to_bits()), 0]);
    h.cpu.set_vreg(2, [u64::from(4.0f32.to_bits()), 0]);
    run(&mut h, 1);
    assert_eq!(f32::from_bits(h.cpu.vreg(0)[0] as u32), 8.0);
    h.cpu.set_vreg(1, [9.0f64.to_bits(), 0]);
    h.cpu.set_vreg(2, [2.0f64.to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 4.5);

    // fneg d0,d1; fabs d0,d1; fsqrt d0,d1; frintm d0,d1
    let mut h = host(&[0x1e61_4020, 0x1e60_c020, 0x1e61_c020, 0x1e65_4020]);
    h.cpu.set_vreg(1, [(-2.5f64).to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 2.5);
    h.cpu.set_vreg(1, [(-2.5f64).to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 2.5);
    h.cpu.set_vreg(1, [9.0f64.to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 3.0);
    h.cpu.set_vreg(1, [(-2.1f64).to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), -3.0);

    // scvtf d0,x1; fcvtzs x0,d1; fcvtzu w0,s1; fcvt d0,s1; fcvt s0,d1
    let mut h = host(&[
        0x9e62_0020,
        0x9e78_0020,
        0x1e39_0020,
        0x1e22_c020,
        0x1e62_4020,
    ]);
    h.cpu.set_reg(1, (-7i64) as u64);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), -7.0);
    h.cpu.set_vreg(1, [(-3.9f64).to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), (-3i64) as u64);
    h.cpu.set_vreg(1, [u64::from(5.9f32.to_bits()), 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 5);
    h.cpu.set_vreg(1, [u64::from(1.5f32.to_bits()), 0]);
    run(&mut h, 1); // fcvt d0,s1
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 1.5);
    h.cpu.set_vreg(1, [2.75f64.to_bits(), 0]);
    run(&mut h, 1); // fcvt s0,d1
    assert_eq!(f32::from_bits(h.cpu.vreg(0)[0] as u32), 2.75);

    // saturation / NaN conversion
    h.cpu.set_vreg(1, [f64::INFINITY.to_bits(), 0]);
    h.cpu.set_pc(CODE + 4); // fcvtzs x0,d1
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), i64::MAX as u64);
    h.cpu.set_vreg(1, [f64::NAN.to_bits(), 0]);
    h.cpu.set_pc(CODE + 4);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0);
    h.cpu.set_reg(0, 0);
    h.cpu.set_vreg(1, [u64::from((-1.0f32).to_bits()), 0]);
    h.cpu.set_pc(CODE + 8); // fcvtzu w0,s1
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0);

    // fcmp: less, equal, unordered, fcmp #0, fcsel
    let mut h = host(&[0x1e61_2000, 0x1e60_2008, 0x1e62_0c20]);
    h.cpu.set_vreg(0, [1.0f64.to_bits(), 0]);
    h.cpu.set_vreg(1, [2.0f64.to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.nzcv(), 0x8000_0000);
    h.cpu.set_vreg(0, [(-0.0f64).to_bits(), 0]);
    h.cpu.set_vreg(1, [0.0f64.to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.nzcv(), 0x6000_0000);
    h.cpu.set_vreg(0, [f64::NAN.to_bits(), 0]);
    h.cpu.set_pc(CODE);
    run(&mut h, 1);
    assert_eq!(h.cpu.nzcv(), 0x3000_0000);
    // fcsel d0,d1,d2,eq: set Z=1, rn=1 (x1), rm=2 (x2)
    let mut h = host(&[0x1e62_0c20]);
    h.cpu.set_nzcv(0x4000_0000);
    h.cpu.set_vreg(1, [7.0f64.to_bits(), 0]);
    h.cpu.set_vreg(2, [9.0f64.to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 7.0);

    // fmadd d0,d1,d2,d3: 2*3 + 4 = 10
    let mut h = host(&[0x1f42_0c20]);
    h.cpu.set_vreg(1, [2.0f64.to_bits(), 0]);
    h.cpu.set_vreg(2, [3.0f64.to_bits(), 0]);
    h.cpu.set_vreg(3, [4.0f64.to_bits(), 0]);
    run(&mut h, 1);
    assert_eq!(f64::from_bits(h.cpu.vreg(0)[0]), 10.0);

    // FMOV general <-> FP both directions: fmov x1,d0 and fmov s2,w1.
    let mut h = host(&[0x9e66_0001, 0x1e27_0022]);
    h.cpu.set_vreg(0, [42.5f64.to_bits(), 0]);
    run(&mut h, 1); // fmov x1, d0
    assert_eq!(h.cpu.reg(1), 42.5f64.to_bits());
    h.cpu.set_reg(1, u64::from(1.25f32.to_bits()));
    run(&mut h, 1); // fmov s2, w1
    assert_eq!(h.cpu.vreg(2)[0] as u32, 1.25f32.to_bits());
    assert_eq!(h.cpu.vreg(2)[1], 0);
}

#[test]
fn simd_structured_loads_stores_and_lanes() {
    let base = DATA + 0x400;
    // ld1 {v0.16b,v1.16b},[x1]; ld1 {v0.16b},[x1],x2; st1 {v0,q1},[x1],#32
    let mut h = host(&[0x4c40_a020, 0x4cc2_7020, 0x4c9f_a020]);
    h.cpu.set_reg(1, base);
    let data: [u8; 32] = std::array::from_fn(|i| i as u8);
    h.mem.write(base, &data).unwrap();
    run(&mut h, 1);
    assert_eq!(get_v(&h, 0), data[..16]);
    assert_eq!(get_v(&h, 1), data[16..]);

    // Register post-index: x2 = 8 moves base by 8 after loading 16 bytes.
    h.cpu.set_reg(2, 8);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(1), base + 8);
    assert_eq!(get_v(&h, 0), data[..16]);

    // Store both registers starting at base and bump x1 by 32.
    h.cpu.set_reg(1, base);
    set_v(&mut h, 0, data[..16].try_into().unwrap());
    set_v(&mut h, 1, data[16..].try_into().unwrap());
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(1), base + 32);
    assert_eq!(h.mem.read(base, 32).unwrap(), data);

    // ld2 {v0.4s, v1.4s}, [x1] deinterleaves 32-bit lanes.
    let mut h = host(&[0x4c40_8820]);
    h.cpu.set_reg(1, base);
    let words: [u32; 8] = std::array::from_fn(|i| 0x1000_0000 + i as u32);
    let mut bytes = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        bytes[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    h.mem.write(base, &bytes).unwrap();
    run(&mut h, 1);
    let v0 = get_v(&h, 0);
    let v1 = get_v(&h, 1);
    for i in 0..4 {
        let got0 = u32::from_le_bytes(v0[4 * i..4 * i + 4].try_into().unwrap());
        let got1 = u32::from_le_bytes(v1[4 * i..4 * i + 4].try_into().unwrap());
        assert_eq!(got0, words[2 * i]);
        assert_eq!(got1, words[2 * i + 1]);
    }

    // st2 {v0.16b, v1.16b}, [x1] interleaves bytes of the two registers.
    let mut h = host(&[0x4c00_8020]);
    h.cpu.set_reg(1, base);
    let a: [u8; 16] = std::array::from_fn(|i| 0xa0 + i as u8);
    let b: [u8; 16] = std::array::from_fn(|i| 0xb0 + i as u8);
    set_v(&mut h, 0, a);
    set_v(&mut h, 1, b);
    run(&mut h, 1);
    let out = h.mem.read(base, 32).unwrap();
    for i in 0..16 {
        assert_eq!(out[2 * i], a[i]);
        assert_eq!(out[2 * i + 1], b[i]);
    }

    // ld1r {v0.16b}, [x1] replicates the first byte to all 16 lanes; the 8B
    // form replicates 8 bytes and zeroes the upper half of the register.
    let mut h = host(&[0x4d40_c020, 0x0d40_c020]);
    h.cpu.set_reg(1, base);
    h.mem.write(base, &[0x7eu8; 16]).unwrap();
    run(&mut h, 1);
    assert_eq!(get_v(&h, 0), [0x7e; 16]);
    set_v(&mut h, 0, [0xff; 16]);
    run(&mut h, 1);
    assert_eq!(
        get_v(&h, 0),
        [0x7e; 8]
            .into_iter()
            .chain([0u8; 8])
            .collect::<Vec<u8>>()
            .as_slice()
    );

    // ld1 {v0.b}[3], [x1] and st1 {v0.s}[2], [x1].
    let mut h = host(&[0x0d40_0c20, 0x4d00_8020]);
    h.cpu.set_reg(1, base);
    h.mem.write(base, &[0x55]).unwrap();
    set_v(&mut h, 0, [0xaa; 16]);
    run(&mut h, 1);
    let mut expected = [0xaa; 16];
    expected[3] = 0x55;
    assert_eq!(get_v(&h, 0), expected);
    let v0: [u8; 16] = std::array::from_fn(|i| 0x10 + i as u8);
    set_v(&mut h, 0, v0);
    run(&mut h, 1);
    assert_eq!(h.mem.read(base, 4).unwrap(), v0[8..12]);
}

#[test]
fn simd_fp_register_conversions_and_immediate_shifts() {
    // fcvtzs d0,d1; fcvtzu s0,s1; scvtf d0,d1; ucvtf s0,s1
    let mut h = host(&[0x5ee1_b820, 0x7ea1_b820, 0x5e61_d820, 0x7e21_d820]);
    h.cpu.set_vreg(1, [(-12.75f64).to_bits(), 0xdead]);
    run(&mut h, 1);
    assert_eq!(h.cpu.vreg(0), [(-12i64) as u64, 0]);
    h.cpu.set_vreg(1, [u64::from(7.9f32.to_bits()), 0xdead]);
    run(&mut h, 1);
    assert_eq!(h.cpu.vreg(0), [7, 0]);
    h.cpu.set_vreg(1, [(-7i64) as u64, 0xdead]);
    run(&mut h, 1);
    assert_eq!(h.cpu.vreg(0), [(-7.0f64).to_bits(), 0]);
    h.cpu.set_vreg(1, [42, 0xdead]);
    run(&mut h, 1);
    assert_eq!(h.cpu.vreg(0), [u64::from(42.0f32.to_bits()), 0]);

    // Vector conversions: fcvtzs 4s, fcvtzu 2d, scvtf 2d, ucvtf 4s.
    let mut h = host(&[0x4ea1_b820, 0x6ee1_b820, 0x4e61_d820, 0x6e21_d820]);
    let floats = [-1.9f32, 2.2, f32::NAN, 1e10];
    let mut bytes = [0u8; 16];
    for (i, f) in floats.iter().enumerate() {
        bytes[4 * i..4 * i + 4].copy_from_slice(&f.to_bits().to_le_bytes());
    }
    set_v(&mut h, 1, bytes);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    let got: [i32; 4] =
        std::array::from_fn(|i| i32::from_le_bytes(out[4 * i..4 * i + 4].try_into().unwrap()));
    assert_eq!(got, [-1, 2, 0, i32::MAX]);

    let doubles = [-5.0f64, 1e20];
    let mut bytes = [0u8; 16];
    for (i, d) in doubles.iter().enumerate() {
        bytes[8 * i..8 * i + 8].copy_from_slice(&d.to_bits().to_le_bytes());
    }
    set_v(&mut h, 1, bytes);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    let got: [u64; 2] =
        std::array::from_fn(|i| u64::from_le_bytes(out[8 * i..8 * i + 8].try_into().unwrap()));
    assert_eq!(got, [0, u64::MAX]);

    h.cpu.set_vreg(1, [(-3i64) as u64, 5]);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    assert_eq!(
        f64::from_bits(u64::from_le_bytes(out[0..8].try_into().unwrap())),
        -3.0
    );
    assert_eq!(
        f64::from_bits(u64::from_le_bytes(out[8..16].try_into().unwrap())),
        5.0
    );

    h.cpu.set_vreg(
        1,
        [
            u64::from(1u32) | (u64::from(2u32) << 32),
            u64::from(3u32) | (u64::from(4u32) << 32),
        ],
    );
    run(&mut h, 1);
    let out = get_v(&h, 0);
    for i in 0..4 {
        let got = f32::from_bits(u32::from_le_bytes(
            out[4 * i..4 * i + 4].try_into().unwrap(),
        ));
        assert_eq!(got, (i + 1) as f32);
    }

    // Immediate shifts: shl d, sshr d, shl 4s, ushr 2d, srshr 4s, shrn, shrn2, rshrn.
    let mut h = host(&[
        0x5f74_5420,
        0x5f4c_0420,
        0x4f23_5420,
        0x6f4c_0420,
        0x4f3d_2420,
        0x0f20_8420,
        0x4f20_8420,
        0x0f20_8c20,
    ]);
    h.cpu.set_vreg(1, [1, 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.vreg(0), [1u64 << 52, 0]);
    h.cpu.set_vreg(1, [0x8000_0000_0000_0000, 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.vreg(0), [0xffff_ffff_ffff_f800, 0]);
    h.cpu.set_vreg(
        1,
        [
            u64::from(1u32) | (u64::from(0x8000_0000u32) << 32),
            u64::from(0xffff_ffffu32) | (u64::from(16u32) << 32),
        ],
    );
    run(&mut h, 1);
    let out = get_v(&h, 0);
    let lanes: [u32; 4] =
        std::array::from_fn(|i| u32::from_le_bytes(out[4 * i..4 * i + 4].try_into().unwrap()));
    assert_eq!(lanes, [8, 0, 0xffff_fff8, 128]);
    h.cpu.set_vreg(1, [0xf000_0000_0000_0001, 42]);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    let lanes: [u64; 2] =
        std::array::from_fn(|i| u64::from_le_bytes(out[8 * i..8 * i + 8].try_into().unwrap()));
    assert_eq!(lanes, [0x0f00, 0]);
    // srshr 4s #3 with [-8, -1, 7, 8].
    let s = [-8i32, -1, 7, 8];
    let mut bytes = [0u8; 16];
    for (i, v) in s.iter().enumerate() {
        bytes[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    set_v(&mut h, 1, bytes);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    let lanes: [i32; 4] =
        std::array::from_fn(|i| i32::from_le_bytes(out[4 * i..4 * i + 4].try_into().unwrap()));
    assert_eq!(lanes, [-1, 0, 1, 1]);
    // shrn v0.2s, v1.2d, #32; shrn2 v0.4s, v1.2d, #32; rshrn.
    h.cpu
        .set_vreg(1, [0x1122_3344_5566_7788, 0xaabb_ccdd_eeff_0011]);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    assert_eq!(&out[0..4], &0x1122_3344u32.to_le_bytes());
    assert_eq!(&out[4..8], &0xaabb_ccddu32.to_le_bytes());
    assert_eq!(&out[8..16], &[0u8; 8]);
    set_v(&mut h, 0, [0xee; 16]);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    assert_eq!(&out[0..8], &[0xee; 8]);
    assert_eq!(&out[8..12], &0x1122_3344u32.to_le_bytes());
    assert_eq!(&out[12..16], &0xaabb_ccddu32.to_le_bytes());
    h.cpu.set_vreg(1, [0x0000_0001_8000_0000, 0]);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    assert_eq!(&out[0..4], &2u32.to_le_bytes());
    assert_eq!(&out[4..8], &0u32.to_le_bytes());
    assert_eq!(&out[8..16], &[0u8; 8]);
}

#[test]
fn lse_acquire_release_and_cas_variants() {
    let base = DATA + 0x100;
    // ldaddal w12,w12,[x11]; swpal w8,w14,[x11]; casal w8,w13,[x11]
    let mut h = host(&[0xb8ec_016c, 0xb8e8_816e, 0x88e8_fd6d]);
    h.cpu.set_reg(11, base);
    h.mem.write_u32(base, 0).unwrap();
    h.cpu.set_reg(12, 5);
    run(&mut h, 1);
    assert_eq!(h.mem.read_u32(base).unwrap(), 5);
    assert_eq!(h.cpu.reg(12), 0); // old value returned in the same register

    h.cpu.set_reg(8, 0x1234);
    run(&mut h, 1);
    assert_eq!(h.mem.read_u32(base).unwrap(), 0x1234);
    assert_eq!(h.cpu.reg(14), 5);

    h.cpu.set_reg(8, 0x1234);
    h.cpu.set_reg(13, 0x5678);
    run(&mut h, 1);
    assert_eq!(h.mem.read_u32(base).unwrap(), 0x5678);
    assert_eq!(h.cpu.reg(8), 0x1234);

    // Failing compare-and-swap leaves memory untouched and returns the
    // observed old value in Rs.
    h.cpu.set_pc(CODE + 8);
    h.cpu.set_reg(8, 0xbad);
    h.cpu.set_reg(13, 0x9999);
    run(&mut h, 1);
    assert_eq!(h.mem.read_u32(base).unwrap(), 0x5678);
    assert_eq!(h.cpu.reg(8), 0x5678);
}

#[test]
fn unsigned_offset_load_with_high_imm12_is_not_misdecoded_as_atomic() {
    // ldrb w0, [x1, #0xb08] (imm12 has bit 11 set and bits[11:10] == 00, which
    // overlaps the bit pattern of an LSE atomic; only mode == 0 is atomic).
    let mut h = host(&[0x396c_2020, 0xb8ec_016c]);
    h.cpu.set_reg(1, DATA);
    h.mem.write(DATA + 0xb08, &[0x5a]).unwrap();
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 0x5a);

    // The actual LSE atomic (ldaddal w12,w12,[x11]) still executes.
    h.cpu.set_reg(11, DATA);
    h.mem.write_u32(DATA, 0).unwrap();
    h.cpu.set_reg(12, 5);
    run(&mut h, 1);
    assert_eq!(h.mem.read_u32(DATA).unwrap(), 5);
    assert_eq!(h.cpu.reg(12), 0);
}

#[test]
fn unsupported_fp_minmax_simd_u_variants_and_casp_trap_as_illegal() {
    // FMAX/FMIN/FMAXNM/FMINNM/FNMUL, SLI, SQSHRUN, SQRSHRUN, CASP W/A/X:
    // valid AArch64 encodings outside the implemented subset that previously
    // matched broader masks and silently executed as another operation.
    for word in [
        0x1E22_4820, // fmax s0,s1,s2
        0x1E22_5820, // fmin s0,s1,s2
        0x1E22_6820, // fmaxnm s0,s1,s2
        0x1E22_7820, // fminnm s0,s1,s2
        0x1E22_8820, // fnmul s0,s1,s2
        0x6F0B_5420, // sli v0.16b,v1.16b,#3
        0x2F0D_8420, // sqshrun v0.8b,v1.8h,#3
        0x2F0D_8C20, // sqrshrun v0.8b,v1.8h,#3
        0x0820_7C82, // casp w0,w1,w2,w3,[x4]
        0x0860_7C82, // caspa w0,w1,w2,w3,[x4]
        0x4820_7C82, // casp x0,x1,x2,x3,[x4]
    ] {
        let mut h = host(&[word]);
        h.mem
            .write_u64(DATA + 0x100, 0x1122_3344_5566_7788)
            .unwrap();
        h.cpu.set_reg(0, 0xAAAA_BBBB_CCCC_DDDD);
        h.cpu.set_reg(1, 0x1111_2222_3333_4444);
        let result = h.cpu.step(&mut h.mem);
        assert!(
            matches!(result, Err(CpuError::IllegalInstruction { insn, .. }) if insn == word),
            "word {word:#08x} must trap, got {result:?}"
        );
        assert_eq!(h.cpu.reg(0), 0xAAAA_BBBB_CCCC_DDDD);
        assert_eq!(h.mem.read_u64(DATA + 0x100).unwrap(), 0x1122_3344_5566_7788);
    }
    // Legal FADD still executes (0x1E222820 = fadd s0,s1,s2).
    let mut h = host(&[0x1E22_2820]);
    h.cpu.set_vreg(1, [u64::from(1.5f32.to_bits()), 0]);
    h.cpu.set_vreg(2, [u64::from(2.25f32.to_bits()), 0]);
    run(&mut h, 1);
    assert_eq!(f32::from_bits(h.cpu.vreg(0)[0] as u32), 3.75);
}

#[test]
fn exclusive_monitor_invalidates_on_store_and_clrex_and_pair_w32_works() {
    let addr = DATA + 0x100;

    // ldxr x0,[x1]; str x2,[x1]; stxr w3,x4,[x1]: intervening store must
    // invalidate the reservation so STXR reports failure and does not write.
    let mut h = host(&[0xc85f_7c20, 0xf900_0022, 0xc803_7c24]);
    h.mem.write_u64(addr, 5).unwrap();
    h.cpu.set_reg(1, addr);
    h.cpu.set_reg(2, 0x99);
    h.cpu.set_reg(4, 0x77);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(0), 5);
    run(&mut h, 1);
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0x99);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(3), 1, "STXR must fail after intervening store");
    assert_eq!(h.mem.read_u64(addr).unwrap(), 0x99);

    // clrex clears the reservation.
    let mut h = host(&[0xc85f_7c20, 0xd503_3f5f, 0xc803_7c24]);
    h.mem.write_u64(addr, 5).unwrap();
    h.cpu.set_reg(1, addr);
    h.cpu.set_reg(4, 0x77);
    run(&mut h, 3);
    assert_eq!(h.cpu.reg(3), 1, "CLREX must invalidate LDXR reservation");
    assert_eq!(h.mem.read_u64(addr).unwrap(), 5);

    // 32-bit pair exclusive: ldxp w0,w1,[x2]; stxp w3,w0,w1,[x2].
    let mut h = host(&[0x887f_0440, 0x8823_0440]);
    h.mem.write_u64(addr, 0).unwrap();
    h.cpu.set_reg(2, addr);
    run(&mut h, 1);
    h.cpu.set_reg(0, 0x0000_0000_AABB_CCDD);
    h.cpu.set_reg(1, 0x0000_0000_1122_3344);
    run(&mut h, 1);
    assert_eq!(
        h.cpu.reg(3),
        0,
        "STXP W must succeed with a live reservation"
    );
    assert_eq!(
        h.mem.read(addr, 8).unwrap(),
        [0xDD, 0xCC, 0xBB, 0xAA, 0x44, 0x33, 0x22, 0x11]
    );
}

#[test]
fn smov_decodes_signed_lane_moves_and_rejects_invalid_widths() {
    // smov w1, v0.b[3] (0x0E072C01) sign-extends byte 3 to 32 bits.
    let mut h = host(&[0x0E07_2C01]);
    // v0 lane s0 = 0x80000080 (byte 3 = 0x80), lane s1 = 0x80000000.
    h.cpu.set_vreg(0, [0x8000_0000_8000_0000, 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(1), 0xFFFF_FF80);

    // smov x1, v0.b[3] (0x4E072C01) sign-extends to 64 bits.
    let mut h = host(&[0x4E07_2C01]);
    h.cpu.set_vreg(0, [0x8000_0000_8000_0000, 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(1), 0xFFFF_FFFF_FFFF_FF80);

    // smov x3, v0.s[1] (0x4E0C2C03) sign-extends a 32-bit lane to 64 bits.
    let mut h = host(&[0x4E0C_2C03]);
    h.cpu.set_vreg(0, [0x8000_0000_0000_0000, 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(3), 0xFFFF_FFFF_8000_0000);

    // UMOV W of S lane is unsigned (0x0E0C3C01) and UMOV X of D lane (0x4E183C01).
    let mut h = host(&[0x0E0C_3C01]);
    h.cpu.set_vreg(0, [0x8000_0000_0000_0000, 0]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(1), 0x8000_0000);

    let mut h = host(&[0x4E18_3C01]);
    h.cpu.set_vreg(0, [0, 0x0123_4567_89AB_CDEF]);
    run(&mut h, 1);
    assert_eq!(h.cpu.reg(1), 0x0123_4567_89AB_CDEF);

    // SMOV W of an S lane is architecturally invalid (W destination only for
    // B/H) and must trap, as must UMOV W of a D lane and SMOV of a D lane.
    for word in [
        0x0E0C_2C01, // smov w1, v0.s[1] (invalid encoding space)
        0x0E18_3C01, // umov w1, v0.d[1] (invalid)
        0x4E18_2C01, // smov x1, v0.d[1] (invalid)
    ] {
        let mut h = host(&[word]);
        let result = h.cpu.step(&mut h.mem);
        assert!(
            matches!(result, Err(CpuError::IllegalInstruction { insn, .. }) if insn == word),
            "word {word:#08x} must trap, got {result:?}"
        );
    }
}

#[test]
fn svc_boundary_clears_exclusive_reservation() {
    // ldxr x0,[x1]; svc #0; stxr w3,x4,[x1]
    let mut h = host(&[0xc85f_7c20, 0xd400_0001, 0xc803_7c24]);
    let addr = DATA + 0x100;
    h.mem.write_u64(addr, 7).unwrap();
    h.cpu.set_reg(1, addr);
    h.cpu.set_reg(4, 0x55);
    assert_eq!(h.cpu.step(&mut h.mem).unwrap(), Step::Continue);
    assert_eq!(h.cpu.step(&mut h.mem).unwrap(), Step::Syscall);
    h.cpu.set_pc(CODE + 8);
    assert_eq!(h.cpu.step(&mut h.mem).unwrap(), Step::Continue);
    assert_eq!(
        h.cpu.reg(3),
        1,
        "SVC boundary must invalidate LDXR reservation"
    );
    assert_eq!(h.mem.read_u64(addr).unwrap(), 7);
}

#[test]
fn pair_load_second_element_faults_report_base_address_and_leave_registers() {
    // ldp x0, x1, [x2] at the last 8 bytes of a mapped region: the first
    // element succeeds, the second crosses into the unmapped next page.
    let boundary = DATA + 0x4000 - 8;
    let mut h = host(&[0xa940_0440]);
    h.cpu.set_reg(2, boundary);
    h.cpu.set_reg(0, 0x1111_1111_1111_1111);
    h.cpu.set_reg(1, 0x2222_2222_2222_2222);
    let err = h.cpu.step(&mut h.mem).unwrap_err();
    assert!(
        matches!(
            err,
            CpuError::Memory { addr, source: MemError::Unmapped(page) }
                if addr == boundary && page == DATA + 0x4000
        ),
        "unexpected ldp fault: {err:?}"
    );
    assert_eq!(h.cpu.reg(0), 0x1111_1111_1111_1111);
    assert_eq!(h.cpu.reg(1), 0x2222_2222_2222_2222);

    // ldxp x0, x4, [x1] crossing the same boundary preserves pair fault
    // addressing at the base and leaves destination registers untouched.
    let mut h = host(&[0xc87f_1020]);
    h.cpu.set_reg(1, boundary);
    h.cpu.set_reg(0, 0x3333_3333_3333_3333);
    h.cpu.set_reg(4, 0x4444_4444_4444_4444);
    let err = h.cpu.step(&mut h.mem).unwrap_err();
    assert!(
        matches!(
            err,
            CpuError::Memory { addr, source: MemError::Unmapped(page) }
                if addr == boundary && page == DATA + 0x4000
        ),
        "unexpected ldxp fault: {err:?}"
    );
    assert_eq!(h.cpu.reg(0), 0x3333_3333_3333_3333);
    assert_eq!(h.cpu.reg(4), 0x4444_4444_4444_4444);
}

#[test]
fn simd_python_template_regressions_widening_permute_table_lookup_and_scalar_dup() {
    // umlal v31.2d, v23.2s, v25.2s; umlal2 v31.2d, v23.4s, v25.4s
    let mut h = host(&[0x2eb9_82ff, 0x6eb9_82ff]);
    let mut n = [0u8; 16];
    for (i, value) in [2u32, 3, 5, 7].into_iter().enumerate() {
        n[4 * i..4 * i + 4].copy_from_slice(&value.to_le_bytes());
    }
    let mut m = [0u8; 16];
    for (i, value) in [11u32, 13, 17, 19].into_iter().enumerate() {
        m[4 * i..4 * i + 4].copy_from_slice(&value.to_le_bytes());
    }
    set_v(&mut h, 23, n);
    set_v(&mut h, 25, m);
    h.cpu.set_vreg(31, [100, 1_000]);
    run(&mut h, 1);
    assert_eq!(h.cpu.vreg(31), [100 + 2 * 11, 1_000 + 3 * 13]);
    run(&mut h, 1); // uses high half source elements and accumulates
    assert_eq!(
        h.cpu.vreg(31),
        [100 + 2 * 11 + 5 * 17, 1_000 + 3 * 13 + 7 * 19]
    );

    // ssubw v29.4s, v29.4s, v28.4h; uaddw v29.4s, v29.4s, v28.4h
    let mut h = host(&[0x0e7c_33bd, 0x2e7c_13bd]);
    let mut wide = [0u8; 16];
    for (i, value) in [1_000u32, 200, 30, 4].into_iter().enumerate() {
        wide[4 * i..4 * i + 4].copy_from_slice(&value.to_le_bytes());
    }
    let narrow = [10u16, 20, 40, 50, 99, 98, 97, 96];
    let mut narrow_bytes = [0u8; 16];
    for (i, value) in narrow.into_iter().enumerate() {
        narrow_bytes[2 * i..2 * i + 2].copy_from_slice(&value.to_le_bytes());
    }
    set_v(&mut h, 29, wide);
    set_v(&mut h, 28, narrow_bytes);
    run(&mut h, 1); // signed wide subtract; low four H source lanes
    let out = get_v(&h, 29);
    let got: [u32; 4] =
        std::array::from_fn(|i| u32::from_le_bytes(out[4 * i..4 * i + 4].try_into().unwrap()));
    assert_eq!(
        got,
        [
            990,
            180,
            u32::wrapping_sub(30, 40),
            u32::wrapping_sub(4, 50)
        ]
    );
    let mut hw = [0u8; 16];
    hw[..4].copy_from_slice(&(-1i32).to_le_bytes());
    set_v(&mut h, 29, hw);
    run(&mut h, 1); // unsigned wide add preserves wrapping low result
    let out = get_v(&h, 29);
    let got0 = u32::from_le_bytes(out[..4].try_into().unwrap());
    assert_eq!(got0, u32::wrapping_add(0xffff_ffff, 10));

    // Permute dispatch must ignore Rm/Q/size: uzp1 v21.8h, v22.8h, v21.8h.
    let mut h = host(&[0x4e55_1ad5]);
    let mut v22 = [0u8; 16];
    for (i, value) in (0u16..8).map(|i| 100 + i).enumerate() {
        v22[2 * i..2 * i + 2].copy_from_slice(&value.to_le_bytes());
    }
    let mut v21 = [0u8; 16];
    for (i, value) in (0u16..8).map(|i| 200 + i).enumerate() {
        v21[2 * i..2 * i + 2].copy_from_slice(&value.to_le_bytes());
    }
    set_v(&mut h, 22, v22);
    set_v(&mut h, 21, v21);
    run(&mut h, 1);
    let out = get_v(&h, 21);
    let got: [u16; 8] =
        std::array::from_fn(|i| u16::from_le_bytes(out[2 * i..2 * i + 2].try_into().unwrap()));
    assert_eq!(got, [100, 102, 104, 106, 200, 202, 204, 206]);

    // mov v31.h[2], v30.h[0]; preserves all other lanes.
    let mut h = host(&[0x6e0a_07df]);
    let bytes: [u8; 16] = std::array::from_fn(|i| i as u8);
    let mut src = bytes;
    src[0..2].copy_from_slice(&0xabcdu16.to_le_bytes());
    set_v(&mut h, 30, src);
    set_v(&mut h, 31, bytes);
    run(&mut h, 1);
    let mut expected = bytes;
    expected[4..6].copy_from_slice(&0xabcdu16.to_le_bytes());
    assert_eq!(get_v(&h, 31), expected);

    // tbl/tbx with two-table range and out-of-range behavior.
    let table0: [u8; 16] = std::array::from_fn(|i| i as u8);
    let table1: [u8; 16] = std::array::from_fn(|i| (0xa0 + i) as u8);
    let mut indexes = [0u8; 16];
    for (i, idx) in indexes.iter_mut().enumerate() {
        *idx = if i < 4 {
            (i * 5) as u8
        } else if i < 8 {
            (16 + i) as u8
        } else {
            0x40 // out of range
        };
    }
    let mut h = host(&[0x4e1d_23c0, 0x4e1d_33c0]);
    set_v(&mut h, 30, table0);
    set_v(&mut h, 31, table1);
    set_v(&mut h, 29, indexes);
    run(&mut h, 1); // tbl v0.16b, {v30, v31}, v29
    let out = get_v(&h, 0);
    for (i, idx) in indexes.into_iter().enumerate() {
        let expected = if (idx as usize) < 32 {
            if (idx as usize) < 16 {
                table0[idx as usize]
            } else {
                table1[idx as usize - 16]
            }
        } else {
            0
        };
        assert_eq!(out[i], expected, "tbl lane {i}");
    }
    let old: [u8; 16] = std::array::from_fn(|i| (0x50 + i) as u8);
    set_v(&mut h, 0, old);
    set_v(&mut h, 30, table0);
    set_v(&mut h, 31, table1);
    set_v(&mut h, 29, indexes);
    run(&mut h, 1); // tbx keeps destination bytes for out-of-range indexes
    let out = get_v(&h, 0);
    for (i, idx) in indexes.into_iter().enumerate() {
        let expected = if (idx as usize) < 32 {
            if (idx as usize) < 16 {
                table0[idx as usize]
            } else {
                table1[idx as usize - 16]
            }
        } else {
            old[i]
        };
        assert_eq!(out[i], expected, "tbx lane {i}");
    }

    // mov s30, v31.s[3] copies one lane to a scalar register and zeros the rest.
    let mut h = host(&[0x5e1c_07fe]);
    let mut src = [0u8; 16];
    for (i, value) in [11u32, 22, 33, 44].into_iter().enumerate() {
        src[4 * i..4 * i + 4].copy_from_slice(&value.to_le_bytes());
    }
    set_v(&mut h, 31, src);
    set_v(&mut h, 30, [0xff; 16]);
    run(&mut h, 1);
    let out = get_v(&h, 30);
    assert_eq!(&out[..4], &44u32.to_le_bytes());
    assert_eq!(&out[4..], &[0u8; 12]);
}

#[test]
fn simd_widening_permute_and_unallocated_ins_encodings() {
    fn get_u32_lanes(v: [u64; 2]) -> [u32; 4] {
        let bytes: [u8; 16] = std::array::from_fn(|i| v[i / 8].to_le_bytes()[i % 8]);
        std::array::from_fn(|i| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
    }

    // Unallocated Q=0 INS element/general encodings must trap, not execute.
    for word in [
        0x2e0c_0420u32,
        0x2e02_0420,
        0x2e04_0420,
        0x2e01_1c20,
        0x2e04_1c20,
    ] {
        let mut h = host(&[word]);
        let result = h.cpu.step(&mut h.mem);
        assert!(
            matches!(result, Err(CpuError::IllegalInstruction { insn, .. }) if insn == word),
            "unallocated word {word:#010x} must trap, got {result:?}"
        );
    }
    // The valid Q=1 MOV Vd.B[0], Vn.B[0] form still executes.
    let mut h = host(&[0x6e01_0420]);
    let src: [u8; 16] = std::array::from_fn(|i| (0x10 + i) as u8);
    set_v(&mut h, 1, src);
    set_v(&mut h, 0, [0u8; 16]);
    run(&mut h, 1);
    let out = get_v(&h, 0);
    assert_eq!(out[0], 0x10);

    // SADDL/UADDL/SSUBL/USUBL (opcodes 0x00/0x08), all Q halves and both
    // signed/unsigned variants, H->S widening.
    let n_h: [u16; 8] = [1, 2, 3, 4, 100, 200, 300, 400];
    let m_h: [u16; 8] = [10, 20, 30, 40, 5, 6, 7, 8];
    let mut n_bytes = [0u8; 16];
    let mut m_bytes = [0u8; 16];
    for i in 0..8 {
        n_bytes[2 * i..2 * i + 2].copy_from_slice(&n_h[i].to_le_bytes());
        m_bytes[2 * i..2 * i + 2].copy_from_slice(&m_h[i].to_le_bytes());
    }
    for q in [false, true] {
        for u in [false, true] {
            for subtract in [false, true] {
                let opcode: u32 = if subtract { 0x08 } else { 0x00 };
                let word = 0x0e20_0000
                    | ((q as u32) << 30)
                    | ((u as u32) << 29)
                    | (1u32 << 22)
                    | (17u32 << 16)
                    | (opcode << 10)
                    | (23u32 << 5)
                    | 24;
                let mut h = host(&[word]);
                set_v(&mut h, 23, n_bytes);
                set_v(&mut h, 17, m_bytes);
                run(&mut h, 1);
                let got = get_u32_lanes(h.cpu.vreg(24));
                let offset = if q { 4 } else { 0 };
                let expected: [u32; 4] = std::array::from_fn(|i| {
                    let a = n_h[offset + i] as i32;
                    let b = m_h[offset + i] as i32;
                    if u {
                        let a = n_h[offset + i] as u32;
                        let b = m_h[offset + i] as u32;
                        if subtract {
                            a.wrapping_sub(b)
                        } else {
                            a.wrapping_add(b)
                        }
                    } else if subtract {
                        a.wrapping_sub(b) as u32
                    } else {
                        a.wrapping_add(b) as u32
                    }
                });
                assert_eq!(got, expected, "opcode {opcode:#x} q={q} u={u}");
            }
        }
    }

    // SADDW/UADDW/SSUBW/USUBW (opcodes 0x04/0x0c), Q=0/1, H->S.
    let wide: [u32; 4] = [1000, 200, 30, 4];
    for q in [false, true] {
        for u in [false, true] {
            for subtract in [false, true] {
                let opcode: u32 = if subtract { 0x0c } else { 0x04 };
                let word = 0x0e20_0000
                    | ((q as u32) << 30)
                    | ((u as u32) << 29)
                    | (1u32 << 22)
                    | (17u32 << 16)
                    | (opcode << 10)
                    | (23u32 << 5)
                    | 24;
                let mut h = host(&[word]);
                let mut wide_bytes = [0u8; 16];
                for (i, value) in wide.into_iter().enumerate() {
                    wide_bytes[4 * i..4 * i + 4].copy_from_slice(&value.to_le_bytes());
                }
                set_v(&mut h, 23, wide_bytes);
                set_v(&mut h, 17, m_bytes);
                run(&mut h, 1);
                let got = get_u32_lanes(h.cpu.vreg(24));
                let offset = if q { 4 } else { 0 };
                let expected: [u32; 4] = std::array::from_fn(|i| {
                    if u {
                        if subtract {
                            wide[i].wrapping_sub(m_h[offset + i] as u32)
                        } else {
                            wide[i].wrapping_add(m_h[offset + i] as u32)
                        }
                    } else {
                        let a = wide[i] as i32;
                        let b = m_h[offset + i] as i32;
                        if subtract {
                            a.wrapping_sub(b) as u32
                        } else {
                            a.wrapping_add(b) as u32
                        }
                    }
                });
                assert_eq!(got, expected, "wide opcode {opcode:#x} q={q} u={u}");
            }
        }
    }

    // SMULL/UMULL and SMLAL/UMLAL, Q=0/1, H->S and S->D.
    for q in [false, true] {
        for u in [false, true] {
            for accumulate in [false, true] {
                let opcode: u32 = if accumulate { 0x20 } else { 0x30 };
                let word = 0x0e20_0000
                    | ((q as u32) << 30)
                    | ((u as u32) << 29)
                    | (1u32 << 22)
                    | (17u32 << 16)
                    | (opcode << 10)
                    | (23u32 << 5)
                    | 24;
                let mut h = host(&[word]);
                set_v(&mut h, 23, n_bytes);
                set_v(&mut h, 17, m_bytes);
                set_v(&mut h, 24, [0x55; 16]);
                run(&mut h, 1);
                let got = get_u32_lanes(h.cpu.vreg(24));
                let offset = if q { 4 } else { 0 };
                let expected: [u32; 4] = std::array::from_fn(|i| {
                    let a = if u {
                        n_h[offset + i] as u32
                    } else {
                        n_h[offset + i] as i16 as i32 as u32
                    };
                    let b = if u {
                        m_h[offset + i] as u32
                    } else {
                        m_h[offset + i] as i16 as i32 as u32
                    };
                    let product = a.wrapping_mul(b);
                    if accumulate {
                        0x5555_5555u32.wrapping_add(product)
                    } else {
                        product
                    }
                });
                assert_eq!(got, expected, "mul opcode {opcode:#x} q={q} u={u}");
            }
        }
        // S->D widening: umull v24.2d, v23.2s, v17.2s / umull2
        let word = 0x0e20_0000
            | ((q as u32) << 30)
            | (1u32 << 29)
            | (2u32 << 22)
            | (17u32 << 16)
            | (0x30u32 << 10)
            | (23u32 << 5)
            | 24;
        let mut h = host(&[word]);
        let mut ns = [0u8; 16];
        let mut ms = [0u8; 16];
        for i in 0..4 {
            ns[4 * i..4 * i + 4].copy_from_slice(&(2u32 + i as u32).to_le_bytes());
            ms[4 * i..4 * i + 4].copy_from_slice(&(10u32 + i as u32).to_le_bytes());
        }
        set_v(&mut h, 23, ns);
        set_v(&mut h, 17, ms);
        run(&mut h, 1);
        let offset = if q { 2 } else { 0 };
        let got = h.cpu.vreg(24);
        for (i, actual) in got.into_iter().enumerate() {
            let a = u64::from(2u32 + (offset + i) as u32);
            let b = u64::from(10u32 + (offset + i) as u32);
            assert_eq!(actual, a * b, "S->D q={q} lane {i}");
        }
    }

    // Permute dispatch ignores Rm (all six ops and multiple Rm values) while
    // computing correct UZP/ZIP/TRN operations for Q=0/1 and size H/S.
    let perm_ops: [(u32, &str); 6] = [
        (0x06, "uzp1"),
        (0x16, "uzp2"),
        (0x0e, "zip1"),
        (0x1e, "zip2"),
        (0x0a, "trn1"),
        (0x1a, "trn2"),
    ];
    for (op_bits, name) in perm_ops {
        for size_code in [1u32, 2u32] {
            let elem = 1usize << size_code;
            for q in [false, true] {
                for rm in [2u32, 17u32, 31u32] {
                    let word = 0x0e00_0000
                        | ((q as u32) << 30)
                        | (size_code << 22)
                        | (rm << 16)
                        | (op_bits << 10)
                        | (22u32 << 5)
                        | 24;
                    let mut h = host(&[word]);
                    let n_bytes: [u8; 16] = std::array::from_fn(|i| (0x10 + i) as u8);
                    let m_bytes: [u8; 16] = std::array::from_fn(|i| (0x80 + i) as u8);
                    set_v(&mut h, 22, n_bytes);
                    set_v(&mut h, rm as usize, m_bytes);
                    run(&mut h, 1);
                    let out = get_v(&h, 24);
                    let width = if q { 16 } else { 8 };
                    let lanes = width / elem;
                    let half = lanes / 2;
                    let read = |bytes: &[u8; 16], idx: usize| -> [u8; 8] {
                        let mut lane = [0u8; 8];
                        lane[..elem].copy_from_slice(&bytes[idx * elem..(idx + 1) * elem]);
                        lane
                    };
                    let mut expected = [0u8; 16];
                    let mut put = |idx: usize, lane: [u8; 8]| {
                        expected[idx * elem..(idx + 1) * elem].copy_from_slice(&lane[..elem]);
                    };
                    match op_bits {
                        0x06 => {
                            for i in 0..half {
                                put(i, read(&n_bytes, 2 * i));
                                put(half + i, read(&m_bytes, 2 * i));
                            }
                        }
                        0x16 => {
                            for i in 0..half {
                                put(i, read(&n_bytes, 2 * i + 1));
                                put(half + i, read(&m_bytes, 2 * i + 1));
                            }
                        }
                        0x0e => {
                            for i in 0..half {
                                put(2 * i, read(&n_bytes, i));
                                put(2 * i + 1, read(&m_bytes, i));
                            }
                        }
                        0x1e => {
                            for i in 0..half {
                                put(2 * i, read(&n_bytes, half + i));
                                put(2 * i + 1, read(&m_bytes, half + i));
                            }
                        }
                        0x0a => {
                            for i in 0..half {
                                put(2 * i, read(&n_bytes, 2 * i));
                                put(2 * i + 1, read(&m_bytes, 2 * i));
                            }
                        }
                        _ => {
                            for i in 0..half {
                                put(2 * i, read(&n_bytes, 2 * i + 1));
                                put(2 * i + 1, read(&m_bytes, 2 * i + 1));
                            }
                        }
                    }
                    assert_eq!(out, expected, "{name} size={size_code} q={q} rm={rm}");
                }
            }
        }
    }
}
