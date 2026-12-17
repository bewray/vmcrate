//! Diagnostic-only comparison of held Windows directory ancestry.
//!
//! Every position must come from an ordinary local NTFS directory that was
//! opened relative to its checked parent without reparsing, with the handles
//! retained during the comparison. The first position is the independently
//! held anchor itself. This module checks the consistency of those values,
//! not their provenance. A relationship never authorizes a mount.

const MAX_COMPONENTS: usize = 64;
const GUID_PREFIX: &[u8] = br"\\?\Volume{";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DirectoryId {
    pub volume_serial: u64,
    pub volume_guid: [u8; 16],
    pub file_id: [u8; 16],
}

impl DirectoryId {
    /// Decode the canonical fixed-volume spelling already verified on the
    /// held handle. Other namespaces and incomplete observations are refused.
    pub(super) fn from_fixed_volume(
        volume: &[u16],
        volume_serial: u64,
        file_id: [u8; 16],
    ) -> Option<Self> {
        if volume.len() != GUID_PREFIX.len() + 39
            || !volume
                .iter()
                .zip(GUID_PREFIX)
                .all(|(&unit, &byte)| u16::from(byte) == unit)
            || volume[GUID_PREFIX.len() + 36..] != [u16::from(b'}'), u16::from(b'\\'), 0]
        {
            return None;
        }
        let mut volume_guid = [0; 16];
        let mut digit_count = 0;
        for (index, &unit) in volume[GUID_PREFIX.len()..][..36].iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if unit != u16::from(b'-') {
                    return None;
                }
            } else {
                let digit = char::from(u8::try_from(unit).ok()?).to_digit(16)? as u8;
                let slot = &mut volume_guid[digit_count / 2];
                *slot = (*slot << 4) | digit;
                digit_count += 1;
            }
        }
        let id = Self {
            volume_serial,
            volume_guid,
            file_id,
        };
        id.is_complete().then_some(id)
    }

    fn is_complete(self) -> bool {
        self.volume_serial != 0 && self.volume_guid != [0; 16] && self.file_id != [0; 16]
    }

    fn same_volume(self, other: Self) -> bool {
        self.volume_serial == other.volume_serial && self.volume_guid == other.volume_guid
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Relationship {
    Same,
    CandidateAncestor,
    CandidateDescendant,
    Disjoint,
    Indeterminate,
}

fn validated_chain(anchor: DirectoryId, chain: &[DirectoryId]) -> bool {
    chain.first() == Some(&anchor)
        && chain.len() <= MAX_COMPONENTS
        && chain.iter().enumerate().all(|(index, id)| {
            id.is_complete() && id.same_volume(anchor) && !chain[..index].contains(id)
        })
}

pub(super) fn compare(
    anchor: DirectoryId,
    candidate: &[DirectoryId],
    boundary: &[DirectoryId],
) -> Relationship {
    if !anchor.is_complete()
        || !validated_chain(anchor, candidate)
        || !validated_chain(anchor, boundary)
    {
        return Relationship::Indeterminate;
    }

    if candidate == boundary {
        Relationship::Same
    } else if boundary.starts_with(candidate) {
        Relationship::CandidateAncestor
    } else if candidate.starts_with(boundary) {
        Relationship::CandidateDescendant
    } else {
        let shared = candidate
            .iter()
            .zip(boundary)
            .take_while(|(left, right)| left == right)
            .count();
        // Diverged chains must not share a later object. Reconvergence is
        // conflicting ancestry (e.g. namespace alias, stale observation), not
        // proof of separation.
        if candidate[shared..]
            .iter()
            .any(|id| boundary[shared..].contains(id))
        {
            Relationship::Indeterminate
        } else {
            Relationship::Disjoint
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> DirectoryId {
        DirectoryId {
            volume_serial: 1,
            volume_guid: [1; 16],
            file_id: [n; 16],
        }
    }

    #[test]
    fn exact_chain_relationships_have_direction() {
        let anchor = id(1);
        let protected = [anchor, id(2)];
        assert_eq!(compare(anchor, &protected, &protected), Relationship::Same);
        assert_eq!(
            compare(anchor, &[anchor], &protected),
            Relationship::CandidateAncestor
        );
        assert_eq!(
            compare(anchor, &[anchor, id(2), id(3)], &protected),
            Relationship::CandidateDescendant
        );
        assert_eq!(
            compare(anchor, &[anchor, id(4)], &protected),
            Relationship::Disjoint
        );
    }

    #[test]
    fn conflicting_or_incomplete_ancestry_is_never_disjoint() {
        let anchor = id(1);
        let protected = [anchor, id(2), id(3), id(4)];
        let other_volume = DirectoryId {
            volume_guid: [2; 16],
            ..id(5)
        };
        let other_serial = DirectoryId {
            volume_serial: 2,
            ..id(5)
        };
        let cases: &[&[DirectoryId]] = &[
            &[],
            &[id(2), id(3)],
            &[anchor, id(0)],
            &[anchor, anchor],
            &[anchor, other_volume],
            &[anchor, other_serial],
            &[anchor, id(5), id(3)],
            &[anchor, id(5), id(4)],
            &[anchor, id(4), id(5)],
        ];
        for chain in cases {
            assert_eq!(
                compare(anchor, chain, &protected),
                Relationship::Indeterminate
            );
            assert_eq!(
                compare(anchor, &protected, chain),
                Relationship::Indeterminate
            );
        }
        let deep_chain: Vec<_> = (1..=MAX_COMPONENTS as u8 + 1).map(id).collect();
        assert_eq!(
            compare(anchor, &deep_chain, &protected),
            Relationship::Indeterminate
        );
    }

    #[test]
    fn fixed_guid_uses_hex_identity_not_display_casing() {
        let parse = |value: &str| {
            let wide = value.encode_utf16().chain([0]).collect::<Vec<_>>();
            DirectoryId::from_fixed_volume(&wide, 1, [5; 16])
        };
        let lower = parse(r"\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\").unwrap();
        let upper = parse(r"\\?\Volume{ABCDEF01-2345-6789-ABCD-EF0123456789}\").unwrap();
        assert!(lower == upper);
        for spelling in [
            r"C:\",
            r"\\server\share\",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\",
            r"\\?\Volume{gggggggg-2345-6789-ABCD-EF0123456789}\",
            r"\\?\Volume{ABCDEF01-2345-6789-ABCD-EF0123456789}\subdir",
        ] {
            assert!(parse(spelling).is_none());
        }
    }
}
