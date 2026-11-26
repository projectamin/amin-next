package Amin::Filter::UI::Element::Diff;

# ui:diff — a unified diff (file=, adds=, dels= are display metadata).  The
# target splits the text into per-line spans so a reviewer can read additions
# and removals apart.  The shared streaming behaviour lives in
# Amin::Filter::UI::Element::Base.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::Filter::UI::Element::Base';

sub kind ($self) { 'diff' }

1;
