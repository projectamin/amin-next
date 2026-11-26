package Amin::Filter::UI::Element::Output;

# ui:output — captured process output (state=running|ok|err).  The target owns
# the presentation: HTML a scrolling pre, the native targets their own console
# view.  The shared streaming behaviour lives in
# Amin::Filter::UI::Element::Base.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::Filter::UI::Element::Base';

sub kind ($self) { 'output' }

1;
