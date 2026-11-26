package Amin::Filter::UI::Element::Code;

# ui:code — a source block (lang= names the language).  The target owns the
# chrome: HTML renders a pre/code pair, the native targets their own source
# view.  The shared streaming behaviour lives in Amin::Filter::UI::Element::Base.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::Filter::UI::Element::Base';

sub kind ($self) { 'code' }

1;
