package Amin::AI::App::Effect;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AXA::UI::Effect';

# The app-wide effect base: every mutating <app:> element lives in the bundle's
# one namespace, whichever surface (bench or workspace) painted it.
sub app_ns     ($self) { 'urn:projectamin:app:ai' }
sub app_prefix ($self) { 'app' }

1;
