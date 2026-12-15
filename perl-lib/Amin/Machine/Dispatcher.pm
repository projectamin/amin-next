package Amin::Machine::Dispatcher;
use v5.38; use warnings; use utf8;
use experimental 'signatures';
use parent 'XML::SAX::Base';

use Amin qw(NS);
use Class::Tiny qw(Handler Log Mode), { chain => undef };

our %FILTERS;
our %RUNTIME_ALLOWED;
my $CATALOG_FROZEN = 0;

# Escape hatch: when true, every machine-spec'd filter is stacked statically
# exactly as before lazy gating existed.  Operational off-switch only —
# t/48 uses it to compare gated output against the legacy full chain.
our $DISABLE_LAZY_CHAIN = 0;

INIT { $CATALOG_FROZEN = 1 }

sub register ($pkg, $class, %meta) {
    my $pos = delete($meta{position}) // 'middle';
    push $FILTERS{$pos}->@*, { class => $class, meta => \%meta };
    $RUNTIME_ALLOWED{$class} = 1 if $CATALOG_FROZEN;
}


sub new ($class, %o) {
    my $self = bless { %o }, $class;
    my $spec = _resolve_spec(\%o);
    $self->{machine_spec} = $spec;
    $self->{Handler} //= _instantiate_handler($spec->{handler});
    $self->{Log}     //= _instantiate_log($spec->{log});
    $self->{chain} = _build_chain($self->Handler, $self->Log, $self->Mode // 'render',
        $self->{late_filters_enable} // { map => 1, ui => 1, ai => 1 },
        $spec->{allowed}, $spec->{filters}, undef, $self->{ui_os} // 'tty',
        $spec->{ui_dialects}, $self->{proxy},
        $self->{map_out} // 'xml', $spec->{map_dialects}, $self->{grant},
        $self->{zcap_token});
    return $self;
}

# The spec-declared BSAX vocabulary band: LocalNames the machine contract adds
# to the codec NAME_ID space (<filter element=…> + <vocab><name>).  Threaded to
# Amin::Generator::BSAX so the decoder resolves band ids without any name being
# wired into Amin core.  Absent in the spec ⇒ empty list.
sub vocab ($self) { $self->{machine_spec}{vocab} // [] }

sub _resolve_spec ($o) {
    my $raw = delete $o->{machine_spec};
    my $spec;
    if ($raw && ref $raw eq 'HASH') {
        if (exists $raw->{allowed}) {
            $spec = $raw;
        } else {
            $spec = { allowed => $raw };
        }
    } else {
        require Amin::Machine::MachineSpec;
        my $ms = Amin::Machine::MachineSpec->new(
            (exists $o->{machine_spec_xml}  ? (xml  => delete $o->{machine_spec_xml})  : ()),
            (exists $o->{machine_spec_path} ? (path => delete $o->{machine_spec_path}) : ()),
            (exists $o->{bc_uri}            ? (bc_uri       => delete $o->{bc_uri})            : ()),
            (exists $o->{bc_hash}           ? (bc_hash      => delete $o->{bc_hash})           : ()),
            (exists $o->{slab_path}         ? (slab_path    => delete $o->{slab_path})         : ()),
            (exists $o->{bctool_path}       ? (bctool_path  => delete $o->{bctool_path})       : ()),
            (exists $o->{signer_name}       ? (signer_name  => delete $o->{signer_name})       : ()),
            (exists $o->{signer_ts}         ? (signer_ts    => delete $o->{signer_ts})         : ()),
            (exists $o->{signer_vk}         ? (signer_vk    => delete $o->{signer_vk})         : ()),
            (exists $o->{signer_sig}        ? (signer_sig   => delete $o->{signer_sig})        : ()),
            (exists $o->{trust_anchor_dir}  ? (trust_anchor_dir => delete $o->{trust_anchor_dir}) : ()),
        );
        $spec = $ms->spec;
    }
    if (%RUNTIME_ALLOWED) {
        $spec->{allowed} = { $spec->{allowed}->%*, %RUNTIME_ALLOWED };
    }
    return $spec;
}

sub _instantiate_handler ($h) {
    return undef unless $h && ref $h eq 'HASH' && $h->{class};
    (my $file = "$h->{class}.pm") =~ s{::}{/}g;
    eval { require $file };
    return undef if $@;
    return $h->{class}->new($h->{attrs} ? $h->{attrs}->%* : ());
}

sub _instantiate_log ($l) {
    return undef unless $l && ref $l eq 'HASH' && $l->{class};
    (my $file = "$l->{class}.pm") =~ s{::}{/}g;
    eval { require $file };
    return undef if $@;
    return $l->{class}->new($l->{attrs} ? $l->{attrs}->%* : ());
}

our @XML_DRIVER_ALIASES = qw(XML::LibXML::SAX XML::SAX::PurePerl);

sub _generator_class ($g) {
    return undef unless $g && ref $g eq 'HASH' && $g->{class};
    my $class = $g->{class};
    (my $file = "$class.pm") =~ s{::}{/}g;
    eval { require $file };
    return $class unless $@;
    # A spec may still name a concrete XML SAX driver this machine does not
    # carry (a dev host has XML::LibXML::SAX, a cross-built node does not).
    # Amin::Generator::XML is that driver's portable face — it resolves to the
    # same event stream, so the spec keeps naming the driver it always did.
    return 'Amin::Generator::XML' if grep { $_ eq $class } @XML_DRIVER_ALIASES;
    return undef;
}

# ── Lazy chain composition ─────────────────────────────────────────────
# The machine spec declares every filter the machine *supports*, with its
# position and element/name binding.  _build_chain composes the base graph
# from what must always be present:
#   • all PERMANENT-position filters            (trust boundary — TR-2.1),
#   • element-agnostic spec filters             (no event can gate them —
#                                                 zcap/net/billing/…),
#   • all runtime-registered (--with-*) filters (explicit user intent).
# Every remaining spec filter (element-scoped, non-permanent) becomes a
# candidate of its position; that position gets a _LazyGate which splices
# the candidate in as its element's start_element flows through, and un-splices
# it after the matching end_element.  No pre-scan, no DOM: the profile itself
# is the decision signal — the same mechanism serves Dispatcher->run and
# event-fed Dispatchers alike.
package Amin::Machine::Dispatcher::_LazyGate;
use v5.38; use warnings; use utf8;
use experimental 'signatures';

use Class::Tiny qw(Handler Log Mode candidates target render proxy grant scope), {
    active => sub { [] },      # [{ node, d, class, doc }] — currently spliced instances
    depth  => sub { 0 },       # shadow element depth for pop bookkeeping
};

# Remember the un-spliced child so window="document" cleanup can restore it,
# then fix the candidate order and reject ambiguous bindings.
sub BUILD ($self, $args) {
    $self->{_base_child} = $self->{Handler};
    $self->_order_candidates;
    return;
}

# The render target this gate serves.  Resolved at stream time, in order:
#   1. an explicit `target` (the --os / chain-build selection),
#   2. $ENV{AMIN_OSTYPE} (a profile-declared target the caller exported).
# '' means platform-neutral: a target-scoped candidate then never matches.
sub effective_target ($self) {
    my $t = $self->target;
    return $t if defined $t && length $t;
    return $ENV{AMIN_OSTYPE} // '';
}

# The verb a candidate class carries, exactly as the static chain sees it
# (see the long note in start_element).  '' = element-only binding.
sub _verb_of ($class) {
    my $v;
    { local $@; $v = eval { $class->name } if defined &{"${class}::name"} }
    return (defined $v && length $v) ? $v : '';
}

# Candidates are tried in order and the first match wins, so order == priority:
# higher first (an app overrides a built-in by raising its priority — axa-plan
# §4.3).  Equal priorities can't decide a match, so two candidates that bind
# the SAME thing (element + namespace + verb + target) at the same priority are
# a hard error, not a silent last-one-wins.
sub _order_candidates ($self) {
    my @c = sort {
        ($b->{meta}{priority} // 0) <=> ($a->{meta}{priority} // 0)
            || $a->{class} cmp $b->{class}
    } $self->candidates->@*;
    my (%pri, %who);
    for my $c (@c) {
        my $m   = $c->{meta};
        my $pri = $m->{priority} // 0;
        my $key = join "\0", ($m->{element} // ''), ($m->{namespace} // ''),
                             _verb_of($c->{class}), ($m->{target} // '');
        if (exists $pri{$key} && $pri{$key} == $pri) {
            die sprintf "Amin: ambiguous element filters bound to <%s> "
                . "(namespace=%s verb=%s target=%s) at equal priority %d: %s vs %s\n",
                ($m->{element} // '?'), ($m->{namespace} // '*'),
                (_verb_of($c->{class}) || '*'), ($m->{target} // '*'),
                $pri, $who{$key}, $c->{class};
        }
        $pri{$key} = $pri;
        $who{$key} = $c->{class};
    }
    $self->candidates(\@c);
    return;
}

# The gate deliberately does NOT inherit XML::SAX::Base.  Dynamic mid-stream
# handler swaps (the splice) go through XML::SAX::Base's event-dispatch caches,
# which are resolved from the construction-time handler — after a splice those
# caches route events along stale paths (observed: starts bypass the newly
# spliced filter, ends reach it).  Instead the gate does what the Dispatcher
# itself does: direct, per-event dispatch to the CURRENT child held in
# {_child}.  Every forwarded event set below matches the Dispatcher's `*$m`
# forwarder list exactly; anything else falls back to AUTOLOAD.

# (element, ns, name-attr) extraction for one SAX event; name picked from any
# `name` attribute form ({}name or {http://…}name).
sub _event_key ($el) {
    my $ln = $el->{LocalName} // $el->{Name} // '';
    my $ns = $el->{NamespaceURI} // '';
    my ($name, $attrs) = (undef, $el->{Attributes} // {});
    for my $k (keys %$attrs) {
        (my $base = $k) =~ s/^\{[^}]*\}//;
        if ($base eq 'name') { $name = $attrs->{$k}{Value}; last }
    }
    return ($ln, $ns, $name);
}

sub start_element ($self, $el) {
    my ($ln, $ns, $name) = _event_key($el);
    $self->depth($self->depth + 1);
    if (length $ln) {
        CAND: for my $c ($self->candidates->@*) {
            next unless ($c->{meta}{element} // '') eq $ln;
            my $cns = $c->{meta}{namespace};
            next if defined $cns && length $cns && $cns ne $ns;
            # Target-scoped candidates only participate when the gate serves
            # their target; a candidate with no target is platform-neutral.
            my $ct = $c->{meta}{target};
            next if defined $ct && length $ct && $ct ne $self->effective_target;
            # Verb matching mirrors how the STATIC chain matches: command
            # classes carry their own verb as a class-level `sub name`
            # (MachineSpec deliberately never copies the spec's name=
            # attribute into meta — the class is the source of truth).
            #   sub name → non-empty verb : event name attr must equal it
            #   sub name → ''  (Exec/Spawn/Signal): matches ANY name attr
            #   no sub name (Sandbox/UCC/AI/Bitcache/…)  : element-only
            my $verb;
            {
                local $@;
                if (defined(&{"$c->{class}::name"})) {
                    $verb = eval { $c->{class}->name };
                }
            }
            if (defined $verb && length $verb) {
                next unless defined $name && length $name && $name eq $verb;
            }
            my $cn = $c->{meta}{name};   # ≈ always undef (see comment above)
            # One live instance per candidate: a nested same-key element is
            # still inside the active instance's capture scope (this mirrors
            # the static chain, where exactly one instance exists).
            next if grep { $_->{class} eq $c->{class} } $self->active->@*;
            # window="document" candidates (spec meta) claim the whole
            # document once triggered: they stay spliced until end_document
            # — filters whose state machine spans beyond their trigger
            # element (ProfileValidator validates across stages +
            # end_document).
            my $doc = (($c->{meta}{window} // '') eq 'document') ? 1 : 0;
            (my $file = "$c->{class}.pm") =~ s{::}{/}g;
            unless ($c->{class}->can('new')) {
                my $ok = eval { require $file; 1 };
                next unless $ok;
            }
            my $rest = $self->{Handler} // return;
            my %cfg = Amin::Machine::Dispatcher::_filter_cfg($c->{meta});
            my $grant = $self->grant;
            $cfg{grant} = $grant if defined $grant && $c->{class}->can('grant');
            $cfg{scope} = $self->scope if $self->scope && $c->{class}->can('scope');
            my $new = $c->{class}->new(
                Handler => $rest, Log => $self->Log, Mode => $self->Mode,
                Name    => $cn,   Element => $c->{meta}{element},
                Render  => $self->render,
                Proxy   => $self->proxy,
                %cfg);
            $new->can('name')    && $new->name($cn);
            $new->can('element') && $new->element($c->{meta}{element});
            $self->{Handler} = $new;          # splice BEFORE forwarding
            push $self->active->@*, { node => $new, d => $self->depth, class => $c->{class}, doc => $doc };
            last CAND;
        }
    }
    my $c = $self->{Handler} or return;         # direct dispatch — no XML::SAX::Base
    return $c->start_element($el);
}

sub end_element ($self, $el) {
    my $c = $self->{Handler};                    # direct dispatch to the CURRENT child
    my $ret = $c ? $c->end_element($el) : undef; # instance sees its own close first
    my $ln = $el->{LocalName} // $el->{Name} // '';
    return $ret unless length $ln;
    my $d = $self->depth - 1;
    $self->depth($d);
    my $st = $self->active;
    if (@$st && !$st->[-1]{doc} && $st->[-1]{d} == $d + 1) {
        my $top = pop @$st;
        $self->{Handler} = $top->{node}->Handler;   # un-splice
    }
    return $ret;
}

# Document-window cleanup: document-scope candidates un-splice at the end of
# the document; the gate returns to its base child thereafter.
sub end_document ($self, @a) {
    my $c = $self->{Handler};
    my $ret = $c ? $c->end_document(@a) : undef;
    @{$self->active} = ();
    $self->{Handler} = $self->{_base_child};
    return $ret;
}

# Direct forwarders for the remaining Dispatcher event set (no XML::SAX::Base
# machinery — see the class-header comment for why caching breaks splices).
sub start_document       ($self, @a) { my $c = $self->{Handler}; return $c ? $c->start_document(@a) : undef }
sub characters           ($self, $d) { my $c = $self->{Handler}; return $c ? $c->characters($d)     : undef }
sub processing_command   ($self, @a) { my $c = $self->{Handler}; return $c ? $c->processing_command(@a) : undef }
sub comment              ($self, @a) { my $c = $self->{Handler}; return $c ? $c->comment(@a)            : undef }
sub ignorable_whitespace ($self, @a) { my $c = $self->{Handler}; return $c ? $c->ignorable_whitespace(@a) : undef }

# Exotic driver calls (set_document_locator, …) follow the current child too.
sub AUTOLOAD {
    my $self = shift;
    (my $m = our $AUTOLOAD) =~ s/.*:://;
    return if $m eq 'DESTROY';
    my $c = $self->{Handler} // return undef;
    return $c->$m(@_) if $c->can($m);
    return undef;
}

package Amin::Machine::Dispatcher;   # resume outer package after _LazyGate
use experimental 'signatures';

for my $m (qw(start_document end_document
              start_element end_element characters
              processing_command comment ignorable_whitespace)) {
    no strict 'refs';
    *$m = sub ($self, @args) {
        # Fail-fast: once a command has failed, the run is over.  Every later
        # event is forwarded straight to the output handler (the chain's base)
        # instead of into the chain, so no further filter or command executes
        # and nothing downstream is reported as having run.  This is the 3.0
        # shape of amin-legacy, where the Dispatcher swapped to Handler::Empty
        # when $spec->{amin_error} was set; here the latch is on the shared Log
        # (see Amin::Log::Standard::halt / Amin::Elt::_halt).
        my $log = $self->{Log};
        if ($log && $log->can('halted') && $log->halted) {
            unless ($self->{_drained}) {
                $self->{_drained} = 1;
                $log->error('[halt] run aborted at the first failed command; '
                          . 'later elements are not processed');
            }
            my $h = $self->{Handler};
            return $h ? $h->$m(@args) : undef;
        }
        return $self->{chain}->$m(@args);
    };
}

# XML::SAX `processing_instruction` (`<?target data?>`), delivered by BOTH the
# XML parser and the BSAX decoder.  It is deliberately NOT in the event set
# above: Amin's contract names a command via `processing_command`, and a PI
# carries arbitrary Target/Data outside the closed-world vocabulary — an escape
# hatch.  So it is never forwarded into the chain; we only record the attempt on
# the machine's loaded Log, so an operator can see that something tried one.
# See bsax `lib.rs` "Escape hatches are not a trust boundary".
sub processing_instruction ($self, $d) {
    my $log = $self->{Log};
    return undef unless $log && $log->can('warn');
    my $tgt = $d->{Target} // '';
    my $dat = $d->{Data}   // '';
    $log->warn("ignored processing instruction (target '$tgt', "
             . length($dat) . ' B of data): not part of the Amin contract');
    return undef;
}

sub run ($pkg_or_self, %o) {
    my $mode      = $o{mode}      // 'render';
    my $late_en   = $o{late_filters_enable} // { map => 1, ui => 1, ai => 1 };
    my $source    = $o{source_xml}  // die "Dispatcher->run needs source_xml";
    my $spec      = _resolve_spec(\%o);
    my $Handler   = $o{Handler} // _instantiate_handler($spec->{handler})
                    // do { require Amin::Handler::Writer; Amin::Handler::Writer->new(indent => 2) };
    my $Log       = $o{Log}     // _instantiate_log($spec->{log})
                    // do { require Amin::Log::Standard; Amin::Log::Standard->new(stderr => 0) };
    my $gen_class = _generator_class($spec->{generator}) // 'Amin::Generator::XML';
    my $ui_os     = $o{ui_os} // 'tty';

    my $self;
    if (ref($pkg_or_self)) { $self = $pkg_or_self; $self->{Mode} = $mode;
        $self->{Handler} //= $Handler; $self->{Log} //= $Log;
        $self->{machine_spec} = $spec;
        $self->{chain} = _build_chain($self->Handler, $self->Log, $mode, $late_en,
            $spec->{allowed}, $spec->{filters}, undef, $ui_os, $spec->{ui_dialects},
            $self->{proxy} // $o{proxy}, $o{map_out} // $self->{map_out} // 'xml',
            $spec->{map_dialects}, $self->{grant} // $o{grant},
            $self->{zcap_token} // $o{zcap_token});
    } else {
        $self = bless({ Mode => $mode, Handler => $Handler, Log => $Log, machine_spec => $spec }, $pkg_or_self);
        $self->{chain} = _build_chain($self->Handler, $self->Log, $mode, $late_en,
            $spec->{allowed}, $spec->{filters}, undef, $ui_os, $spec->{ui_dialects},
            $o{proxy}, $o{map_out} // 'xml', $spec->{map_dialects}, $o{grant},
            $o{zcap_token});
    }
    (my $gen_file = "$gen_class.pm") =~ s{::}{/}g;
    eval { require $gen_file };
    $gen_class->new(Handler => $self)->parse_string($source);
    $self->Handler->can('output') && return $self->Handler->output;
    return;
}

# A spec filter's declared attributes ARE its configuration — the machine spec
# is the contract.  The chain binds the structural keys itself (position picks
# the region, element/name/target/namespace/priority/window drive matching), so
# everything else declared on the <filter> is handed to the constructor: that is
# how Storage::Bitcache gets its slab_path/bctool_path from the spec rather than
# defaulting, so a profile's <bc:object> fetch reads the CAS the spec names.
sub _filter_cfg ($meta) {
    return () unless $meta && ref $meta eq 'HASH';
    my %structural = map { $_ => 1 } qw(
        position element target name namespace priority window);
    return map { $_ => $meta->{$_} } grep { !$structural{$_} } keys %$meta;
}

sub _build_chain ($h, $l, $mode, $late_enable = {}, $allowed = undef, $spec_filters = undef, $realized = undef, $ui_os = 'tty', $ui_dialects = undef, $proxy = undef, $map_out = 'xml', $map_dialects = undef, $grant = undef, $zcap_token = undef) {
    my $head = $h;
    # One request-scope hash shared by the token verifier and every authority
    # gate in the chain: a verified token publishes its permissions here
    # (`seq` bumps), which the gates treat as authoritative.
    my $scope = { seq => 0 };
    # Filters are never auto-loaded; they are always machine-spec declared.
    # When _build_chain is called directly without a spec (e.g. from tests),
    # fall back to the bundled default machine_spec.xml so the chain still
    # composes the full filter set from a declared source.
    if (!$spec_filters || !@$spec_filters) {
        require Amin::Machine::MachineSpec;
        my $default = Amin::Machine::MachineSpec->new->spec;
        $spec_filters  = $default->{filters};
        $allowed     //= $default->{allowed};
        $ui_dialects //= $default->{ui_dialects};
        $map_dialects //= $default->{map_dialects};
    }
    elsif (!defined $ui_dialects || !defined $map_dialects) {
        require Amin::Machine::MachineSpec;
        my $default = Amin::Machine::MachineSpec->new->spec;
        $ui_dialects  //= $default->{ui_dialects};
        $map_dialects //= $default->{map_dialects};
    }

    # The shared render contexts.  Which dialect serves a target is a contract
    # fact declared in the spec (<ui-dialect>/<map-dialect>), never a class-name
    # rule.  A ui: target with no dialect (tty/neutral) yields no render — and,
    # since every ui: element filter is target-scoped, no splicing at all: the
    # subtree passes through untouched.  `--out=xml` deliberately selects no
    # map dialect, so Topology only annotates the profile.
    my $target_for = sub ($dialects, $key) {
        return undef unless defined $dialects && defined $key;
        my $d = $dialects->{$key} or return undef;
        my $cls = $d->{class};
        return undef unless defined $cls && length $cls;
        unless ($cls->can('new')) {
            (my $file = "$cls.pm") =~ s{::}{/}g;
            eval { require $file; 1 };
        }
        return $cls->can('new') ? $cls->new : undef;
    };
    my $render     = $target_for->($ui_dialects,  $ui_os);
    my $map_render = $target_for->($map_dialects, $map_out);
    my %by_p;
    my %cands_by_p;
    if ($spec_filters && @$spec_filters) {
        for my $f (@$spec_filters) {
            my $p = $f->{meta}{position} // 'middle';
            my $el = $f->{meta}{element};
            # Partition (see lazy-composition block above): element-scoped,
            # non-permanent spec filters become gate candidates; permanent and
            # element-agnostic filters are always in the graph statically.
            # Candidate classes load here too — code and tests rely on statics
            # of loaded filter classes (registry / current_scope_attrs — see
            # Placement.pm and Spawn), and a gated instance needs its class.
            if (!$DISABLE_LAZY_CHAIN && defined $el && length $el && $p ne 'permanent') {
                (my $file = "$f->{class}.pm") =~ s{::}{/}g;
                # Capture per-require: a stale $@ here would poison the
                # instantiate loop's own guard below (next-if-$@).
                my $ok = eval { require $file; 1 };
                next unless $ok;    # unloadable class was never in the static chain either
                push @{ $cands_by_p{$p} }, $f;
            }
            else {
                push @{ $by_p{$p} }, $f;
            }
        }
    }
    # Merge runtime-registered filters (%FILTERS) — covers --with-begin /
    # --with-middle / --with-end CLI registration and any register() calls
    # after INIT.  Only include those present in $allowed (or all when no
    # allowlist is in effect).  Runtime entries are tagged so the chain
    # loop below never applies profile-scoped selection to them:
    # --with-* registration is explicit user intent, always honored.
    for my $pos (qw(end late middle begin permanent)) {
        my $filters = $FILTERS{$pos} // [];
        for my $f (@$filters) {
            next if defined $allowed && !$allowed->{$f->{class}};
            $f->{meta}{position} //= $pos;
            my $p = $f->{meta}{position};
            push @{ $by_p{$p} }, $f;
        }
    }
    # Canonical order: end → late → middle → begin → permanent.
    # Within each position, reverse so the first-listed/registered filter is
    # the outermost of that position.  permanent ends up outermost overall
    # (trust boundary sees events first — TR-2.1).
    for my $pos (qw(end late middle begin permanent)) {
        # Position gate — created BEFORE the region's static members, so it
        # sits at the region's INNERMOST boundary (below them, above the next
        # deeper position).  This keeps canonical ordering and the trust
        # boundary intact: the outermost static member of each region (e.g.
        # Auth::ZCap for begin) remains the region's outermost node, and
        # begin-region candidates splice in BELOW the auth/HW filters rather
        # than ahead of them (TR-2.1).  Start/end events crossing the gate
        # splice in / un-splice the region's element-scoped candidates.
        if (!$DISABLE_LAZY_CHAIN && (my $cands = $cands_by_p{$pos})) {
            $head = Amin::Machine::Dispatcher::_LazyGate->new(
                Handler    => $head,
                Log        => $l,
                Mode       => $mode,
                target     => $ui_os,
                candidates => $cands,
                render     => $render,
                proxy      => $proxy,
                grant      => $grant,
                scope      => $scope,
            );
        }
        my $filters = $by_p{$pos} // [];
        for my $f (reverse @$filters) {
            # Target selection is data, not class names: a filter bound to a
            # `target` (the spec declares UI::SwiftUI→ios, UI::Compose→android)
            # is composed only when the effective --os/AMIN_OSTYPE value
            # matches.  A filter with no target is platform-neutral.  The
            # mode gates below (map/ui/ai) are a separate axis — whether the
            # region is active for the requested mode at all.
            next if $pos eq 'late' && (
                ($f->{class} =~ /::Map::/ && !$late_enable->{map}) ||
                ($f->{class} =~ /::AI::Graph/ && !$late_enable->{ai}) ||
                ($f->{class} =~ /::UI::/ && !$late_enable->{ui}) ||
                (length($f->{meta}{target} // '') && $f->{meta}{target} ne $ui_os));
            (my $file = "$f->{class}.pm") =~ s{::}{/}g;
            unless ($f->{class}->can('new')) {
                my $ok = eval { require $file; 1 };   # locally scoped: no stale $@ into the loop
                next unless $ok;
            }
            # A request's grant is request data, not spec data: every
            # authority filter receives the same single `grant` (each domain
            # picks out its own vocabulary).  When a request presents a zcap
            # token, ZCap verifies it and publishes the token's signed v2
            # permissions to `$scope`; the authorities prefer that over the
            # host grant, so the verified scope is authoritative.
            my %cfg = _filter_cfg($f->{meta});
            if ($f->{class}->can('grant') && $f->{class}->can('grant_kind')) {
                $cfg{grant} = $grant if defined $grant;
            }
            $cfg{scope} = $scope if $f->{class}->can('scope');
            if ($zcap_token && $f->{class}->can('request_token')) {
                $cfg{request_token} = $zcap_token;
            }
            $head = $f->{class}->new(
                Handler => $head, Log => $l, Mode => $mode,
                Name    => $f->{meta}{name},
                Element => $f->{meta}{element},
                Render  => (($f->{meta}{namespace} // '') eq 'http://projectamin.org/ns/map/1')
                             ? $map_render : $render,
                Proxy   => $proxy,
                %cfg);
            $head->can('name')    && $head->name($f->{meta}{name});
            $head->can('element') && $head->element($f->{meta}{element});
        }
    }
    return $head;
}

1;
