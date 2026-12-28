//! Just enough of the BPF Type Format to find where a kernel structure keeps
//! a field: the eBPF process monitor reads `task_struct` and `mm_struct`,
//! whose layouts differ between kernels and builds.
//!
//! The format: <https://docs.kernel.org/bpf/btf.html>.

use anyhow::{bail, Context};

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

#[derive(Debug, Clone, Copy)]
struct Type {
    name: u32,
    kind: u32,
    kind_flag: bool,
    vlen: usize,
    /// Size, or the type referred to, depending on the kind.
    size_or_type: u32,
    /// Where the kind-specific data after the common part starts.
    extra: usize,
}

pub struct Btf<'a> {
    types: Vec<Type>,
    data: &'a [u8],
    strings: &'a [u8],
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

impl<'a> Btf<'a> {
    pub fn parse(raw: &'a [u8]) -> anyhow::Result<Btf<'a>> {
        let magic = raw.get(0..2).map(|m| u16::from_ne_bytes([m[0], m[1]]));
        if magic != Some(MAGIC) {
            bail!("not BTF (or not in this machine's byte order)");
        }
        let header = |at| u32_at(raw, at).context("BTF header cut short");
        let hdr_len = header(4)? as usize;
        let (type_off, type_len) = (header(8)? as usize, header(12)? as usize);
        let (str_off, str_len) = (header(16)? as usize, header(20)? as usize);
        let section = |off: usize, len: usize| {
            let start = hdr_len.checked_add(off)?;
            raw.get(start..start.checked_add(len)?)
        };
        let data = section(type_off, type_len).context("BTF types outside the data")?;
        let strings = section(str_off, str_len).context("BTF strings outside the data")?;

        // Type ids start at 1; 0 is `void`.
        let mut types = vec![Type { name: 0, kind: 0, kind_flag: false, vlen: 0, size_or_type: 0, extra: 0 }];
        let mut at = 0;
        while at < data.len() {
            let field = |n: usize| u32_at(data, at + 4 * n).context("BTF type cut short");
            let info = field(1)?;
            let t = Type {
                name: field(0)?,
                kind: (info >> 24) & 0x1f,
                kind_flag: info >> 31 == 1,
                vlen: (info & 0xffff) as usize,
                size_or_type: field(2)?,
                extra: at + 12,
            };
            let extra = match t.kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * t.vlen,
                KIND_ENUM | KIND_FUNC_PROTO => 8 * t.vlen,
                0..=19 => 0,
                k => bail!("BTF type kind {k} is not known"),
            };
            types.push(t);
            at = t.extra + extra;
        }
        Ok(Btf { types, data, strings })
    }

    fn name(&self, offset: u32) -> &'a [u8] {
        let rest = self.strings.get(offset as usize..).unwrap_or_default();
        &rest[..rest.iter().position(|b| *b == 0).unwrap_or(rest.len())]
    }

    fn get(&self, id: u32) -> Option<&Type> {
        self.types.get(id as usize)
    }

    /// The members of a structure or union: name, type id, bit offset.
    fn members(&self, t: &Type) -> impl Iterator<Item = (u32, u32, u32)> + '_ {
        let (extra, flag) = (t.extra, t.kind_flag);
        (0..t.vlen).filter_map(move |i| {
            let at = extra + 12 * i;
            let offset = u32_at(self.data, at + 8)?;
            // With the kind flag, the top 8 bits are a bitfield's size.
            Some((u32_at(self.data, at)?, u32_at(self.data, at + 4)?, if flag { offset & 0xff_ffff } else { offset }))
        })
    }

    /// The size in bytes of a type, through typedefs and qualifiers.
    fn size_of(&self, id: u32) -> Option<usize> {
        let t = self.resolve(id)?;
        match t.kind {
            KIND_INT | KIND_STRUCT | KIND_UNION | KIND_ENUM | KIND_ENUM64 => Some(t.size_or_type as usize),
            KIND_PTR => Some(8),
            KIND_ARRAY => {
                // Element type, index type, number of elements.
                let elem = u32_at(self.data, t.extra)?;
                let n = u32_at(self.data, t.extra + 8)? as usize;
                self.size_of(elem)?.checked_mul(n)
            }
            _ => None,
        }
    }

    /// Where `member` is in structure `strukt`, in bytes, and its size. A
    /// member of an unnamed structure or union inside it counts as its own.
    /// `member` may be a path through structures held inside one another,
    /// such as `f_path.dentry` in `file` (not through pointers).
    pub fn member(&self, strukt: &str, member: &str) -> anyhow::Result<(u32, usize)> {
        let mut t = *self
            .types
            .iter()
            .find(|t| t.kind == KIND_STRUCT && self.name(t.name) == strukt.as_bytes())
            .with_context(|| format!("no struct {strukt} in the kernel's BTF"))?;
        let (mut bits, mut id) = (0u32, 0u32);
        let mut parts = member.split('.').peekable();
        while let Some(part) = parts.next() {
            let (b, i) =
                self.find(&t, part.as_bytes(), 0).with_context(|| format!("no field {member} in struct {strukt}"))?;
            bits = bits.checked_add(b).context("offset out of range")?;
            id = i;
            if parts.peek().is_some() {
                t = *self
                    .resolve(id)
                    .filter(|t| matches!(t.kind, KIND_STRUCT | KIND_UNION))
                    .with_context(|| format!("{strukt}.{part} is not a structure"))?;
            }
        }
        if bits % 8 != 0 {
            bail!("{strukt}.{member} is a bitfield");
        }
        let size = self.size_of(id).with_context(|| format!("size of {strukt}.{member}"))?;
        Ok((bits / 8, size))
    }

    /// A type, through typedefs and qualifiers.
    fn resolve(&self, mut id: u32) -> Option<&Type> {
        for _ in 0..32 {
            let t = self.get(id)?;
            match t.kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => id = t.size_or_type,
                _ => return Some(t),
            }
        }
        None
    }

    fn find(&self, t: &Type, member: &[u8], depth: u32) -> Option<(u32, u32)> {
        if depth > 8 {
            return None;
        }
        for (name, id, bits) in self.members(t) {
            if name != 0 {
                if self.name(name) == member {
                    return Some((bits, id));
                }
                continue;
            }
            let Some(inner) = self.get(id).filter(|i| matches!(i.kind, KIND_STRUCT | KIND_UNION)) else {
                continue;
            };
            if let Some((inner_bits, id)) = self.find(inner, member, depth + 1) {
                return Some((bits.checked_add(inner_bits)?, id));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds BTF from types given as (name, info, size_or_type, extra words).
    fn build(strings: &[&str], types: &[(u32, u32, u32, &[u32])]) -> Vec<u8> {
        let mut strs = vec![0u8];
        for s in strings {
            strs.extend(s.bytes().chain([0]));
        }
        let mut data = Vec::new();
        for (name, info, size, extra) in types {
            for w in [*name, *info, *size].iter().chain(extra.iter()) {
                data.extend(w.to_ne_bytes());
            }
        }
        let mut out = Vec::new();
        out.extend(MAGIC.to_ne_bytes());
        out.extend([1, 0]); // version, flags
        for w in [24u32, 0, data.len() as u32, data.len() as u32, strs.len() as u32] {
            out.extend(w.to_ne_bytes());
        }
        out.extend(data);
        out.extend(strs);
        out
    }

    fn info(kind: u32, vlen: u32) -> u32 {
        (kind << 24) | vlen
    }

    /// Like the kernel's: `mm_struct` keeps its fields in an unnamed
    /// structure, and `task_struct` has a bitfield.
    fn kernel_like() -> Vec<u8> {
        // Strings: 1 "long", 10 "mm_struct", 20 "arg_start", 30 "arg_end",
        // 38 "task_struct", 50 "mm", 53 "tgid", 58 "flags", 64 "pid_t"
        let strings = ["long", "mm_struct", "arg_start", "arg_end", "task_struct", "mm", "tgid", "flags", "pid_t"];
        let at = |s: &str| {
            let mut off = 1;
            for x in strings {
                if x == s {
                    return off;
                }
                off += x.len() as u32 + 1;
            }
            panic!("{s}")
        };
        build(
            &strings,
            &[
                // 1: long
                (at("long"), info(KIND_INT, 0), 8, &[64]),
                // 2: struct { long arg_start; long arg_end; } at bits 0 and 64
                (0, info(KIND_STRUCT, 2), 16, &[at("arg_start"), 1, 0, at("arg_end"), 1, 64]),
                // 3: struct mm_struct { long pad; struct {...}; }
                (at("mm_struct"), info(KIND_STRUCT, 2), 24, &[at("long"), 1, 0, 0, 2, 64]),
                // 4: struct mm_struct *
                (0, info(KIND_PTR, 0), 3, &[]),
                // 5: typedef long pid_t (wrong size on purpose: 8)
                (at("pid_t"), info(KIND_TYPEDEF, 0), 1, &[]),
                // 6: struct task_struct { flags:3 (bitfield); mm at 64; tgid at 128 }
                (
                    at("task_struct"),
                    (1 << 31) | info(KIND_STRUCT, 3),
                    24,
                    &[at("flags"), 1, (3 << 24) | 5, at("mm"), 4, 64, at("tgid"), 5, 128],
                ),
            ],
        )
    }

    #[test]
    fn finds_members_through_unnamed_structs() {
        let raw = kernel_like();
        let btf = Btf::parse(&raw).unwrap();
        assert_eq!(btf.member("mm_struct", "arg_start").unwrap(), (8, 8));
        assert_eq!(btf.member("mm_struct", "arg_end").unwrap(), (16, 8));
        assert_eq!(btf.member("task_struct", "mm").unwrap(), (8, 8));
        assert_eq!(btf.member("task_struct", "tgid").unwrap(), (16, 8));
        assert!(btf.member("task_struct", "flags").unwrap_err().to_string().contains("bitfield"));
        assert!(btf.member("task_struct", "real_parent").is_err());
        assert!(btf.member("cred", "uid").is_err());
    }

    /// Like `file.f_path.dentry` and `sock.__sk_common.skc_v6_daddr`.
    #[test]
    fn follows_paths_through_named_structs() {
        // Strings: 1 "long", 6 "path", 11 "dentry", 18 "file", 23 "f_path", 30 "addr", 35 "u8"
        let raw = build(
            &["long", "path", "dentry", "file", "f_path", "addr", "u8"],
            &[
                (1, info(KIND_INT, 0), 8, &[64]),
                // 2: struct path { long mnt; long dentry; }
                (6, info(KIND_STRUCT, 2), 16, &[1, 1, 0, 11, 1, 64]),
                // 3: typedef struct path path_t
                (6, info(KIND_TYPEDEF, 0), 2, &[]),
                // 4: u8, 5: u8[16]
                (35, info(KIND_INT, 0), 1, &[8]),
                (0, info(KIND_ARRAY, 0), 0, &[4, 1, 16]),
                // 6: struct file { long x; path_t f_path; u8 addr[16]; }
                (18, info(KIND_STRUCT, 3), 40, &[1, 1, 0, 23, 3, 64, 30, 5, 192]),
            ],
        );
        let btf = Btf::parse(&raw).unwrap();
        assert_eq!(btf.member("file", "f_path.dentry").unwrap(), (16, 8));
        assert_eq!(btf.member("file", "f_path").unwrap(), (8, 16));
        assert_eq!(btf.member("file", "addr").unwrap(), (24, 16));
        assert!(btf.member("file", "addr.x").is_err(), "not a structure");
        assert!(btf.member("file", "f_path.inode").is_err());
    }

    #[test]
    fn rejects_damaged_btf() {
        let raw = kernel_like();
        assert!(Btf::parse(&raw[..raw.len() - 40]).is_err(), "strings cut off");
        assert!(Btf::parse(&raw[..10]).is_err());
        assert!(Btf::parse(b"not btf at all, at all").is_err());
        // Types that refer to types that do not exist, or to themselves.
        let bad = build(
            &["s", "a", "b"],
            &[(1, info(KIND_STRUCT, 2), 8, &[3, 999, 0, 5, 2, 0]), (0, info(KIND_TYPEDEF, 0), 2, &[])],
        );
        let btf = Btf::parse(&bad).unwrap();
        assert!(btf.member("s", "a").is_err(), "no such type");
        assert!(btf.member("s", "b").is_err(), "a typedef of itself");
        for cut in 0..raw.len() {
            let _ = Btf::parse(&raw[..cut]).map(|b| b.member("task_struct", "tgid"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_this_kernel() {
        let Ok(raw) = std::fs::read("/sys/kernel/btf/vmlinux") else { return };
        let btf = Btf::parse(&raw).unwrap();
        assert_eq!(btf.member("mm_struct", "arg_start").unwrap().1, 8);
        assert_eq!(btf.member("task_struct", "tgid").unwrap().1, 4);
    }
}
