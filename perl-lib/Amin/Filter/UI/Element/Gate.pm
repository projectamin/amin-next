package Amin::Filter::UI::Element::Gate;

# ui:gate — an approval gate: a titled card (id=, kind=, state=
# pending|approved|denied|auto) whose children are the decision.  The app
# states the intent; the target draws the card.  The shared streaming behaviour
# lives in Amin::Filter::UI::Element::Base.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::Filter::UI::Element::Base';

sub kind ($self) { 'gate' }

1;
