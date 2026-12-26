//! Unwind records supply candidate entry points even when symbols are stripped.
//! Invalid optional metadata must not prevent ordinary entry traversal.
use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, UnwindSection};
use object::{BinaryFormat, File, Object, ObjectSection};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn candidates(file: &File<'_>) -> BTreeSet<(u64, &'static str)> {
    let mut starts = BTreeSet::new();
    match file.format() {
        BinaryFormat::Elf => {
            starts.extend(
                elf_ranges(file)
                    .into_keys()
                    .map(|start| (start, "ELF unwind")),
            );
        }
        BinaryFormat::Pe => {
            if let Some(section) = file.section_by_name(".pdata")
                && let Ok(data) = section.data()
            {
                let base = file.relative_address_base();
                for record in data.as_chunks::<12>().0 {
                    let rva = |offset: usize| {
                        u32::from_le_bytes(record[offset..offset + 4].try_into().unwrap()) as u64
                    };
                    let (start, end, info) = (rva(0), rva(4), rva(8));
                    if start != 0
                        && start < end
                        && info != 0
                        && let Some(address) = base.checked_add(start)
                    {
                        starts.insert((address, "PE unwind"));
                    }
                }
            }
        }
        _ => (),
    }
    starts
}

pub(crate) fn elf_ranges(file: &File<'_>) -> BTreeMap<u64, u64> {
    let mut ranges = BTreeMap::new();
    if let Some(section) = file.section_by_name(".eh_frame")
        && let Ok(data) = section.data()
    {
        let mut bases = BaseAddresses::default().set_eh_frame(section.address());
        if let Some(text) = file.section_by_name(".text") {
            bases = bases.set_text(text.address())
        }
        if let Some(got) = file.section_by_name(".got") {
            bases = bases.set_got(got.address())
        }
        let mut frames = EhFrame::new(data, LittleEndian);
        frames.set_address_size(8);
        let mut entries = frames.entries(&bases);
        while let Ok(Some(entry)) = entries.next() {
            if let CieOrFde::Fde(partial) = entry
                && let Ok(frame) = partial.parse(EhFrame::cie_from_offset)
                && frame.len() > 0
            {
                if let Some(end) = frame.initial_address().checked_add(frame.len()) {
                    ranges.insert(frame.initial_address(), end);
                }
            }
        }
    }
    ranges
}
