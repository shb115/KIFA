DEFAULT balanced-property files and the attack stages that read them.

All supports are in the S-box-input frame X_r of round r of the last
DEFAULT-LAYER (rounds counted 0..27 inside that layer); the *_summary.txt files
are kernel-miner outputs in the S-box-output frame of the previous round, and
the .txt supports are P applied to them.  X_r is balanced under the fault the
attack injects; "Nr" in a directory name is the number of rounds from the fault
to the state the file describes.

  file                                        state  holds for                          read by
  ------------------------------------------  -----  ---------------------------------  ------------------------------------------
  7r_nibble_fault/properties_7r_nibble_fault  X_27   7 rounds after a nibble fault      8round_attack_kifa_nibble_fault (Stage 1)
                                                     (fault at X_20)
                                              X_26   7 rounds after the nibble fault    9round_attack_kifa_nibble_fault_simple_ks
                                                     at X_19                            (Stage 2); 9round_attack_kifa_nibble_fault
                                                                                        (r2 check only)
                                              X_26   8 rounds after the byte fault      10round_attack_kifa_byte_fault_simple_ks
                                                     at X_18 (the nibble file holds     (Stage 2); 10round_attack_kifa_byte_fault
                                                     there too, checked below)          (r2 check only)
  8r_nibble_fault/properties_8r_nibble_fault  X_27   8 rounds after the nibble fault    9round_attack_kifa_nibble_fault and
                                                     at X_19                            ..._simple_ks (Stage 1)
  9r_byte_fault/properties_9r_byte_fault      X_27   9 rounds after the byte fault      10round_attack_kifa_byte_fault and
                                                     at X_18                            ..._simple_ks (Stage 1)
  6r_nibble_fault/properties_6r_nibble_fault  X_25   6 rounds after the nibble fault    9round_attack_kifa_nibble_fault_simple_ks
                                                     at X_19, and 7 rounds after the    and 10round_attack_kifa_byte_fault_simple_ks
                                                     byte fault at X_18                 (Stage 3)

The four random-position attacks of the paper
(9round_attack_kifa_random_position_nibble_fault,
10round_attack_kifa_random_position_byte_fault and their _simple_ks versions) fault
a uniformly random nibble of X_19 or byte of X_18 in each structure and read the
same files at the same stages as their chosen-position companions, the attacks of
the same name without "random_position_", which fault nibble 0 or byte 0 (the table
above names the companions); the second check below shows that every prop holds at
every fault position.

The 8r nibble and 9r byte .txt files are byte-identical: the 8-round nibble-fault
and the 9-round byte-fault balanced spaces are the same 32-dimensional space.
The 8r summary says valid_csv: None (the miner did not validate it); the check
below validates it.  6r_nibble_fault/ has no summary file: its 64 masks are the
unit bits 4i and 4i+2 (see the header of the .txt), not a miner output.

Check:  DEFAULT/Codes/key_recovery_validation/check_default_properties.c measures
the balanced space at X_25, X_26 and X_27 for both fault models and both key
schedules (kernel dimensions 96, 64, 32), checks that every prop of each file
lies in it, and validates every prop on 1000 random keys x 1000 fault structures
per key (10^6 structures, fresh base plaintexts) for each fault model and key
schedule, the validation protocol of the BAKSHEESH and GIFT-128 kernel miner.
No prop is unbalanced on any of them.  Its output is
DEFAULT/Results/paper/key_recovery_validation/default_property_check.txt (about
75 s on 20 threads with OpenMP and -march=native, about 110 s without -march=native,
as for the shipped output).  All of this is for the fault at nibble 0 or
byte 0.  The same output also checks, once, the Stage-1 algebra of paper Section
4.1 on the 32 X_27 props (the block "Stage-1 algebra at X_27"): the affine
components {0,1,6,7,8,9,e,f} of S^-1, the key-dependent bit u_1 xor u_2 of rank 32,
one combination per nibble, the 12 weight-4 props, and no nonzero mask of the span
on 3 or fewer nibbles.

Check at every fault position:  DEFAULT/Codes/key_recovery_validation/
check_default_positions.c repeats the measurement at each of the 32 nibble
positions of X_19 and the 16 byte positions of X_18, for both key schedules.  At
every position the balanced spaces at X_25, X_26 and X_27 contain the position-0
spaces (dimensions 96 to 99, 64 to 67 and 32 to 35 for the nibble fault, exactly
96, 64 and 32 for the byte fault), every prop of the file each stage reads lies in
them and is balanced on 1000 random keys x 1000 fault structures per key at that
position, and the intersection of the spaces over all positions is exactly the
position-0 space.  Its output is
DEFAULT/Results/paper/key_recovery_validation/default_position_check.txt (about
20 minutes on 20 threads with OpenMP).

../difa_rent_property/7r_nibble_fault/ holds DIFA-Rent's 32 7-round masks, read
only by 8round_attack_difa_rent_nibble_fault.  ../difa_property/ holds the bits
DiFA's method proves balanced (milp/mine_default/): the 64 bits of the 6r file at
X_25 and nothing at X_26 or X_27, read by no attack.

../nibble21_experiment/kifa_property/ holds the balanced spaces for a fault fixed at
nibble 21 of X_19 (99, 67 and 35 dimensions at X_25, X_26, X_27, containing the
nibble-0 files above, plus 3 on the ciphertext); read only by the nibble-21 variants
in ../nibble21_experiment/, whose README.txt has the result.
