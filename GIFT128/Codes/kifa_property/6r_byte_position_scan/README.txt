GIFT-128 6-round balanced-property mining scan across all 16 byte-fault positions.

Each byteNN/ folder holds the kernel-miner output for a byte fault injected at
byte position NN (state bits 8*NN .. 8*NN+7) of GIFT-128, mined for 6-round
balanced properties (the Stage-1 property depth of the KIFA 8R byte attack,
paper Section 4.2).

Files per position:
  summary.txt                            mining parameters + counts
                                         (kernel_basis_rows, validated_basis_masks)
  kernel_basis_masks.csv                 the mined balanced-property masks
  kernel_basis_matrix.csv                kernel basis in matrix form
  kernel_basis_validation.csv            per-mask validation results
  discovery_matrix.csv                   raw parity-observation matrix mined
  validation_constraint_basis_matrix.csv validation constraint basis

Validated balanced-property count per byte position (from summary.txt):
  pos  0  1  2  3  4  5  6  7   8  9 10 11 12 13 14 15
  cnt 38 38 24 22 34 34 22 20  38 38 24 22 34 34 22 20

The count is position-dependent; position 0 attains the maximum (38, shared with
positions 1, 8, 9).  The 8R byte attack fixes position 0; the 38 masks there are
listed in ../6r_byte_fault/properties_6r_byte_fault.txt and in full in paper
Appendix C (Table 16).  This scan substantiates the per-position counts of paper
Section 4.2 and Appendix C (Table 15).
