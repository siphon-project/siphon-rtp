
use siphon_rtp_codec::evs::enc::transient_detection::CheckSubblocksForAttack;

impl StateVisitor<'_> {
    /// The list of indices the encoder state owns: the oracle prints the two columns separately.
    pub fn indice_list(&mut self, pre: &str, name: &str, list: &mut [Indice]) {
        let value_key = format!("{pre}{name}.value");
        let bits_key = format!("{pre}{name}.nb_bits");
        match &mut self.mode {
            Mode::Dump(out) => {
                // The value of a free slot (`nb_bits == -1`) is not defined: the reference's list is
                // an uninitialised array on `main`'s stack. Both sides print it as 0.
                out.push((
                    value_key,
                    list.iter()
                        .map(|i| if i.nb_bits == -1 { 0 } else { i64::from(i.value) })
                        .collect(),
                ));
                out.push((bits_key, list.iter().map(|i| i64::from(i.nb_bits)).collect()));
            }
            Mode::Fill(pattern) => {
                for indice in list {
                    indice.value.fill(pattern);
                    indice.nb_bits.fill(pattern);
                }
            }
            Mode::Load(map) => {
                for (key, take) in [(&value_key, true), (&bits_key, false)] {
                    let values = map
                        .get(key)
                        .unwrap_or_else(|| panic!("no {key} in the oracle dump"));
                    assert_eq!(values.len(), list.len(), "{key}: length");
                    for (indice, &value) in list.iter_mut().zip(values) {
                        if take {
                            indice.value = value as u16;
                        } else {
                            indice.nb_bits = value as i16;
                        }
                    }
                }
            }
        }
    }

    /// A pointer the reference sets to a sibling struct of the state: only whether it is set.
    pub fn flag(&mut self, pre: &str, name: &str, flag: &mut bool) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *flag = values[0] != 0;
        } else {
            self.push(key, vec![i64::from(*flag)]);
        }
    }

    /// `TransientDetector::CheckSubblocksForAttack`: set or NULL.
    pub fn check_subblocks(&mut self, pre: &str, name: &str, function: &mut CheckSubblocksForAttack) {
        let key = format!("{pre}{name}");
        if let Some(values) = self.loaded(&key) {
            *function = if values[0] != 0 {
                CheckSubblocksForAttack::GetAttackForTcxDecision
            } else {
                CheckSubblocksForAttack::None
            };
        } else {
            self.push(key, vec![i64::from(*function != CheckSubblocksForAttack::None)]);
        }
    }
}
