//! `ui:` target contract and the closed-world Guard / per-kind element filters.

use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;

use amin_sax::{Attributes, SaxError};

use crate::util::{fwd_chars, fwd_end, fwd_start, ClarkAttrs};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS, UI_NS};

/// The closed-world `ui:` vocabulary (43 kinds).
pub const KINDS: [&str; 43] = [
    "app", "scene", "list", "row", "column", "hstack", "vstack", "stack", "grid",
    "section", "card", "progress", "alert", "sheet", "toolbar", "searchable",
    "item", "label", "text", "markdown", "badge", "sparkline", "button",
    "navigate", "image", "asyncimage", "swap", "audio", "form", "field",
    "select", "option", "table", "tr", "cell", "style", "player", "equalizer",
    "visualizer", "code", "diff", "output", "gate",
];

/// Shared per-chain render context (`FilterArgs::render`).
pub type SharedRender = Rc<RefCell<Box<dyn UiRender>>>;

/// The streaming `ui:` target contract (Perl `Amin::UI::Target::*`).
pub trait UiRender {
    /// The `amin:stream` channel text targets publish on (empty for event targets).
    fn channel(&self) -> &str;

    /// Open a frame and emit this element's opening fragment.
    fn open(&mut self, kind: &str, attrs: &ClarkAttrs, handler: &Option<Node>);

    /// Contribute character data to the innermost open frame.
    fn text(&mut self, text: &str);

    /// Close the innermost frame and emit its closing fragment.
    fn close(&mut self, kind: &str, handler: &Option<Node>);

    /// Kind of the innermost open frame.
    fn top_kind(&self) -> Option<String>;

    /// The target as a map graph renderer, when it is one.
    fn as_map(&mut self) -> Option<&mut dyn MapRender> {
        None
    }
}

/// A map graph passed to `emit_graph`.
#[derive(Debug, Clone, Default)]
pub struct MapGraph {
    /// Region ids and metadata.
    pub regions: Vec<MapRegion>,
    /// Nodes by id.
    pub nodes: Vec<MapNode>,
    /// Edges.
    pub edges: Vec<MapEdge>,
}

/// One map region.
#[derive(Debug, Clone, Default)]
pub struct MapRegion {
    /// Region id.
    pub id: String,
    /// Accent colour.
    pub accent: String,
    /// Background.
    pub bg: String,
    /// Node ids in this region.
    pub nodes: Vec<String>,
}

/// One map server node.
#[derive(Debug, Clone, Default)]
pub struct MapNode {
    /// Node id.
    pub id: String,
    /// Status.
    pub status: String,
    /// Flavor.
    pub flavor: String,
    /// Location.
    pub location: String,
    /// Region id.
    pub region: String,
}

/// One map link.
#[derive(Debug, Clone, Default)]
pub struct MapEdge {
    /// Endpoint a.
    pub a: String,
    /// Endpoint b.
    pub b: String,
    /// Cost.
    pub cost: String,
    /// Colour.
    pub color: String,
}

/// Optional map graph sink implemented by render targets that carry one.
pub trait MapRender {
    /// Emit the completed topology graph.
    fn emit_graph(&mut self, graph: &MapGraph, handler: &Option<Node>);
}

/// Downcast a `FilterArgs::render` handle.
#[must_use]
pub fn shared_render(args: &FilterArgs) -> Option<SharedRender> {
    args.render
        .as_ref()
        .and_then(|r| r.downcast_ref::<SharedRender>().cloned())
}

/// The public render handle type stored in `ChainContext::render`.
#[must_use]
pub fn wrap_render(render: Box<dyn UiRender>) -> Rc<dyn Any> {
    Rc::new(Rc::new(RefCell::new(render))) as Rc<dyn Any>
}

fn deliver_text(handler: &Option<Node>, channel: &str, text: &str) -> Result<(), SaxError> {
    if text.is_empty() {
        return Ok(());
    }
    let list = crate::util::attr_list(AMIN_NS, "amin", &[("channel", channel)]);
    fwd_start(handler, AMIN_NS, "stream", "amin:stream", &list)?;
    fwd_chars(handler, text)?;
    fwd_end(handler, AMIN_NS, "stream", "amin:stream")
}

#[derive(Debug, Clone)]
struct TextFrame {
    kind: String,
    pad: String,
    attrs: ClarkAttrs,
    text: String,
    had: bool,
    container: bool,
    first: String,
    close_had: String,
    close_empty: String,
    post: Option<String>,
}

struct Cont {
    head: String,
    first: Option<String>,
    close_had: Option<String>,
    close_empty: Option<String>,
    post: Option<String>,
}

impl Cont {
    fn simple(head: String) -> Self {
        Self {
            head,
            first: None,
            close_had: None,
            close_empty: None,
            post: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    SwiftUi,
    Compose,
}

fn attr_clark(attrs: &ClarkAttrs, name: &str) -> String {
    attrs.get(name).to_string()
}

fn ident(s: &str) -> String {
    let words: Vec<&str> = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return "Root".to_string();
    }
    let mut id = String::new();
    for w in words {
        let mut chars = w.chars();
        if let Some(first) = chars.next() {
            id.extend(first.to_uppercase());
            id.push_str(&chars.as_str().to_lowercase());
        }
    }
    if id.starts_with(|c: char| c.is_ascii_digit()) {
        id.insert(0, 'N');
    }
    id
}

fn lit(s: &str) -> String {
    let mut t = s.replace('\\', "\\\\");
    t = t.replace('"', "\\\"");
    t = t.replace('\n', "\\n");
    t = t.replace('\r', "\\r");
    format!("\"{t}\"")
}

fn field_type(attrs: &ClarkAttrs) -> &'static str {
    match attr_clark(attrs, "type").as_str() {
        "secure" => "secure",
        "toggle" => "toggle",
        "number" => "number",
        "multiline" => "multiline",
        "hidden" => "hidden",
        _ => "text",
    }
}

fn truthy(v: &str) -> bool {
    if v.is_empty() {
        return false;
    }
    !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no")
}

fn eq_bars(attrs: &ClarkAttrs) -> u32 {
    let n = attr_clark(attrs, "bars");
    if (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = n.parse::<u32>() {
            if (2..=64).contains(&v) {
                return v;
            }
        }
    }
    32
}

fn eq_mode(attrs: &ClarkAttrs) -> &'static str {
    if attr_clark(attrs, "mode") == "wave" {
        "wave"
    } else {
        "bars"
    }
}

fn vis_mode(attrs: &ClarkAttrs) -> &'static str {
    match attr_clark(attrs, "mode").as_str() {
        "ripple" => "ripple",
        "vortex" => "vortex",
        _ => "plasma",
    }
}

fn swift_cont(kind: &str, pad: &str, pad1: &str, attrs: &ClarkAttrs) -> Option<Cont> {
    let title = attr_clark(attrs, "title");
    let spacing = attr_clark(attrs, "spacing");
    let sp = if spacing.is_empty() {
        String::new()
    } else {
        format!(", spacing: {spacing}")
    };
    if kind == "app" {
        return Some(Cont {
            head: format!(
                "{pad}struct {}View: View {{\n{pad1}var body: some View {{\n",
                ident(&title)
            ),
            first: Some(String::new()),
            close_had: Some(format!("\n{pad1}}}\n{pad}}}")),
            close_empty: Some(format!("\n{pad1}}}\n{pad}}}")),
            post: None,
        });
    }
    if kind == "scene" {
        return Some(Cont::simple(format!("{pad}WindowGroup")));
    }
    if kind == "list" {
        return Some(Cont::simple(format!("{pad}List")));
    }
    if kind == "stack" {
        return Some(Cont::simple(format!("{pad}ZStack")));
    }
    if kind == "item" {
        return Some(Cont::simple(format!("{pad}HStack")));
    }
    if kind == "vstack" {
        return Some(Cont::simple(if spacing.is_empty() {
            format!("{pad}VStack")
        } else {
            format!("{pad}VStack(spacing: {spacing})")
        }));
    }
    if kind == "hstack" {
        return Some(Cont::simple(if spacing.is_empty() {
            format!("{pad}HStack")
        } else {
            format!("{pad}HStack(spacing: {spacing})")
        }));
    }
    if kind == "column" {
        return Some(Cont::simple(format!("{pad}VStack(alignment: .leading{sp})")));
    }
    if kind == "row" {
        return Some(Cont::simple(format!("{pad}HStack(alignment: .center{sp})")));
    }
    if kind == "grid" {
        return Some(Cont::simple(format!(
            "{pad}LazyVGrid(columns: [GridItem(.adaptive(minimum: 120))]{sp})"
        )));
    }
    if kind == "section" {
        return Some(Cont::simple(format!(
            "{pad}Section(header: Text({}))",
            lit(&title)
        )));
    }
    if kind == "card" {
        return Some(Cont {
            head: format!("{pad}VStack(alignment: .leading, spacing: 8)"),
            first: None,
            close_had: None,
            close_empty: None,
            post: Some(format!("\n{pad1}.padding()")),
        });
    }
    if kind == "button" {
        return Some(Cont::simple(format!("{pad}Button({})", lit(&title))));
    }
    if kind == "navigate" {
        return Some(Cont::simple(format!(
            "{pad}NavigationLink({})",
            lit(&title)
        )));
    }
    if kind == "toolbar" {
        return Some(Cont::simple(format!("{pad}.toolbar")));
    }
    if kind == "sheet" {
        return Some(Cont::simple(format!(
            "{pad}.sheet(isPresented: $showSheet)"
        )));
    }
    if kind == "alert" {
        return Some(Cont::simple(format!(
            "{pad}.alert({}, isPresented: $showAlert)",
            lit(&title)
        )));
    }
    if kind == "form" {
        let method = attr_clark(attrs, "method");
        let method = if method.is_empty() {
            "get".to_string()
        } else {
            method
        };
        return Some(Cont {
            head: format!("{pad}Form"),
            first: None,
            close_had: None,
            close_empty: None,
            post: Some(format!(
                "\n{pad1}.onSubmit {{ axaSubmit(method: {}, action: {}) }}",
                lit(&method),
                lit(&attr_clark(attrs, "action"))
            )),
        });
    }
    if kind == "select" {
        return Some(Cont::simple(format!(
            "{pad}Picker(\"\", selection: .constant(0))"
        )));
    }
    if kind == "table" {
        return Some(Cont::simple(format!("{pad}VStack")));
    }
    if kind == "tr" {
        return Some(Cont::simple(format!("{pad}HStack")));
    }
    if kind == "cell" {
        return Some(Cont::simple(format!("{pad}Group")));
    }
    if kind == "swap" {
        let mode = attr_clark(attrs, "mode");
        let mode = if mode.is_empty() {
            "replace".to_string()
        } else {
            mode
        };
        return Some(Cont::simple(format!(
            "{pad}AxaSwap(target: {}, mode: {})",
            lit(&attr_clark(attrs, "for")),
            lit(&mode)
        )));
    }
    if kind == "player" {
        return Some(Cont {
            head: format!("{pad}VStack(alignment: .leading, spacing: 10)"),
            first: None,
            close_had: None,
            close_empty: None,
            post: Some(format!(
                "\n{pad1}.padding(12)\n{pad1}.background(.quaternary, in: RoundedRectangle(cornerRadius: 12))"
            )),
        });
    }
    None
}

fn swift_field(attrs: &ClarkAttrs) -> String {
    let ty = field_type(attrs);
    let name = attr_clark(attrs, "name");
    let ph = attr_clark(attrs, "placeholder");
    let label = lit(if ph.is_empty() { &name } else { &ph });
    let val = lit(&attr_clark(attrs, "value"));
    match ty {
        "hidden" => format!("EmptyView() // hidden field {}", lit(&name)),
        "secure" => format!("SecureField({label}, text: .constant({val}))"),
        "toggle" => format!(
            "Toggle({label}, isOn: .constant({}))",
            if truthy(&attr_clark(attrs, "value")) {
                "true"
            } else {
                "false"
            }
        ),
        "number" => format!(
            "TextField({label}, text: .constant({val})).keyboardType(.decimalPad)"
        ),
        "multiline" => format!("TextEditor(text: .constant({val}))"),
        _ => format!("TextField({label}, text: .constant({val}))"),
    }
}

fn swift_leaf(kind: &str, pad: &str, attrs: &ClarkAttrs, text: &str, in_player: bool) -> String {
    let title = attr_clark(attrs, "title");
    let url = attr_clark(attrs, "url");
    let points = attr_clark(attrs, "points");
    let src = {
        let s = attr_clark(attrs, "src");
        if s.is_empty() {
            title.clone()
        } else {
            s
        }
    };
    match kind {
        "text" => format!("{pad}Text({})", lit(text)),
        "markdown" => format!("{pad}Text({}) /* ui:markdown */", lit(text)),
        "label" => format!("{pad}Label({}, systemImage: \"tag\")", lit(&title)),
        "progress" => format!("{pad}ProgressView()"),
        "image" => format!("{pad}Image({}).resizable()", lit(&title)),
        "asyncimage" => format!("{pad}AsyncImage(url: URL(string: {})!)", lit(&url)),
        "audio" if in_player => format!(
            "{pad}AxaAudioTransport(url: URL(string: {})!)",
            lit(&src)
        ),
        "audio" => format!("{pad}Text({}) // ui:audio", lit(&src)),
        "equalizer" => format!(
            "{pad}AxaEqualizer(bars: {}, mode: {})",
            eq_bars(attrs),
            lit(eq_mode(attrs))
        ),
        "visualizer" => format!("{pad}AxaVisualizer(mode: {})", lit(vis_mode(attrs))),
        "sparkline" => format!("{pad}SparklineView(values: {points})"),
        "searchable" => format!("{pad}.searchable(text: $query)"),
        "badge" => format!(
            "{pad}Text({}).badge({})",
            lit(text),
            if points.is_empty() { "1" } else { &points }
        ),
        "field" => format!("{pad}{}", swift_field(attrs)),
        "option" => format!("{pad}Text({})", lit(text)),
        "style" => format!("{pad}/* ui:style */"),
        other => format!("{pad}EmptyView() /* ui:{other} unimplemented */"),
    }
}

fn compose_cont(kind: &str, pad: &str, pad1: &str, attrs: &ClarkAttrs) -> Option<Cont> {
    let title = attr_clark(attrs, "title");
    let spacing = attr_clark(attrs, "spacing");
    let varr = if spacing.is_empty() {
        String::new()
    } else {
        format!("verticalArrangement = Arrangement.spacedBy({spacing}.dp)")
    };
    let harr = if spacing.is_empty() {
        String::new()
    } else {
        format!("horizontalArrangement = Arrangement.spacedBy({spacing}.dp)")
    };
    let title_l = lit(&title);
    if kind == "app" {
        return Some(Cont {
            head: format!("{pad}@Composable\n{pad}fun {}() {{\n", ident(&title)),
            first: Some(String::new()),
            close_had: Some(format!("\n{pad}}}")),
            close_empty: Some(format!("\n{pad}}}")),
            post: None,
        });
    }
    if kind == "scene" {
        return Some(Cont::simple(format!("{pad}Surface")));
    }
    if kind == "list" {
        return Some(Cont::simple(format!("{pad}LazyColumn")));
    }
    if kind == "stack" {
        return Some(Cont::simple(format!("{pad}Box")));
    }
    if kind == "item" {
        return Some(Cont::simple(format!("{pad}Row")));
    }
    if kind == "vstack" || kind == "column" {
        return Some(Cont::simple(if varr.is_empty() {
            format!("{pad}Column")
        } else {
            format!("{pad}Column({varr})")
        }));
    }
    if kind == "hstack" {
        return Some(Cont::simple(if harr.is_empty() {
            format!("{pad}Row")
        } else {
            format!("{pad}Row({harr})")
        }));
    }
    if kind == "row" {
        let mut args = vec!["verticalAlignment = Alignment.CenterVertically".to_string()];
        if !harr.is_empty() {
            args.push(harr);
        }
        return Some(Cont::simple(format!("{pad}Row({})", args.join(", "))));
    }
    if kind == "grid" {
        let extra = if varr.is_empty() {
            String::new()
        } else {
            format!(", {varr}")
        };
        return Some(Cont::simple(format!(
            "{pad}LazyVerticalGrid(columns = GridCells.Adaptive(minSize = 120.dp){extra})"
        )));
    }
    if kind == "card" {
        return Some(Cont::simple(format!("{pad}Card")));
    }
    if kind == "section" {
        return Some(Cont {
            head: format!(
                "{pad}Column {{\n{pad1}Text({title_l}, style = MaterialTheme.typography.titleMedium)"
            ),
            first: Some("\n".to_string()),
            close_had: Some(format!("\n{pad}}}")),
            close_empty: Some(format!("\n{pad}}}")),
            post: None,
        });
    }
    if kind == "button" {
        return Some(Cont {
            head: format!("{pad}Button(onClick = {{ }})"),
            first: Some(" {\n".to_string()),
            close_had: Some(format!("\n{pad}}}")),
            close_empty: Some(format!(" {{ Text({title_l}) }}")),
            post: None,
        });
    }
    if kind == "navigate" {
        return Some(Cont {
            head: format!("{pad}TextButton(onClick = {{ }})"),
            first: Some(" {\n".to_string()),
            close_had: Some(format!("\n{pad}}}")),
            close_empty: Some(format!(" {{ Text({title_l}) }}")),
            post: None,
        });
    }
    if kind == "toolbar" {
        return Some(Cont {
            head: format!("{pad}TopAppBar(title = {{ Text({title_l}) }}"),
            first: Some(", actions = {\n".to_string()),
            close_had: Some(format!("\n{pad}}})")),
            close_empty: Some(")".to_string()),
            post: None,
        });
    }
    if kind == "sheet" {
        return Some(Cont::simple(format!(
            "{pad}ModalBottomSheet(onDismissRequest = {{ }})"
        )));
    }
    if kind == "alert" {
        return Some(Cont::simple(format!(
            "{pad}AlertDialog(onDismissRequest = {{ }})"
        )));
    }
    if kind == "form" {
        let method = attr_clark(attrs, "method");
        let method = if method.is_empty() {
            "get".to_string()
        } else {
            method
        };
        return Some(Cont::simple(format!(
            "{pad}AxaForm(method = {}, action = {})",
            lit(&method),
            lit(&attr_clark(attrs, "action"))
        )));
    }
    if kind == "select" || kind == "table" {
        return Some(Cont::simple(format!("{pad}Column")));
    }
    if kind == "tr" {
        return Some(Cont::simple(format!("{pad}Row")));
    }
    if kind == "cell" {
        return Some(Cont::simple(format!("{pad}Box")));
    }
    if kind == "swap" {
        let mode = attr_clark(attrs, "mode");
        let mode = if mode.is_empty() {
            "replace".to_string()
        } else {
            mode
        };
        return Some(Cont::simple(format!(
            "{pad}AxaSwap(target = {}, mode = {})",
            lit(&attr_clark(attrs, "for")),
            lit(&mode)
        )));
    }
    if kind == "player" {
        return Some(Cont::simple(format!("{pad}AxaAudioPlayer")));
    }
    let _ = pad1;
    None
}

fn compose_field(attrs: &ClarkAttrs) -> String {
    let ty = field_type(attrs);
    let name = attr_clark(attrs, "name");
    let ph = attr_clark(attrs, "placeholder");
    let label = format!(
        "label = {{ Text({}) }}",
        lit(if ph.is_empty() { &name } else { &ph })
    );
    let val = lit(&attr_clark(attrs, "value"));
    let base = format!("value = {val}, onValueChange = {{ }}, {label}");
    match ty {
        "hidden" => format!("Unit // hidden field {}", lit(&name)),
        "secure" => format!(
            "TextField({base}, visualTransformation = PasswordVisualTransformation())"
        ),
        "toggle" => format!(
            "Switch(checked = {}, onCheckedChange = {{ }})",
            if truthy(&attr_clark(attrs, "value")) {
                "true"
            } else {
                "false"
            }
        ),
        "number" => format!(
            "TextField({base}, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))"
        ),
        "multiline" => {
            let n = attr_clark(attrs, "lines");
            let rows = if (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) {
                n.parse::<u32>().ok().filter(|v| *v > 0).unwrap_or(4)
            } else {
                4
            };
            format!("TextField({base}, minLines = {rows})")
        }
        _ => format!("TextField({base})"),
    }
}

fn compose_leaf(kind: &str, pad: &str, attrs: &ClarkAttrs, text: &str, in_player: bool) -> String {
    let title = attr_clark(attrs, "title");
    let url = attr_clark(attrs, "url");
    let points = attr_clark(attrs, "points");
    let src = {
        let s = attr_clark(attrs, "src");
        if s.is_empty() {
            title.clone()
        } else {
            s
        }
    };
    match kind {
        "text" => format!("{pad}Text({})", lit(text)),
        "markdown" => format!("{pad}Text({}) // ui:markdown", lit(text)),
        "label" => format!("{pad}Text({}) // ui:label", lit(&title)),
        "badge" => format!("{pad}Badge {{ Text({}) }}", lit(text)),
        "progress" => format!("{pad}CircularProgressIndicator()"),
        "image" => format!(
            "{pad}Image(painter = painterResource({}), contentDescription = null)",
            lit(&title)
        ),
        "asyncimage" => format!(
            "{pad}AsyncImage(model = {}, contentDescription = null)",
            lit(&url)
        ),
        "audio" if in_player => format!("{pad}AxaAudioTransport(url = {})", lit(&src)),
        "audio" => format!("{pad}Text({}) // ui:audio", lit(&src)),
        "equalizer" => format!(
            "{pad}AxaEqualizer(bars = {}, mode = {})",
            eq_bars(attrs),
            lit(eq_mode(attrs))
        ),
        "visualizer" => format!("{pad}AxaVisualizer(mode = {})", lit(vis_mode(attrs))),
        "sparkline" => format!("{pad}Sparkline(points = {points})"),
        "searchable" => format!("{pad}/* ui:searchable */"),
        "field" => format!("{pad}{}", compose_field(attrs)),
        "option" => format!("{pad}Text({})", lit(text)),
        "style" => format!("{pad}/* ui:style */"),
        other => format!("{pad}/* ui:{other} unimplemented */"),
    }
}

struct TextTarget {
    dialect: Dialect,
    stack: Vec<TextFrame>,
    buf: String,
}

impl TextTarget {
    fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            stack: Vec::new(),
            buf: String::new(),
        }
    }

    fn ind(n: usize) -> String {
        "    ".repeat(n)
    }

    fn emit(&mut self, s: &str) {
        self.buf.push_str(s);
    }

    fn take(&mut self) -> String {
        std::mem::take(&mut self.buf)
    }

    fn cont(&self, kind: &str, pad: &str, pad1: &str, attrs: &ClarkAttrs) -> Option<Cont> {
        match self.dialect {
            Dialect::SwiftUi => swift_cont(kind, pad, pad1, attrs),
            Dialect::Compose => compose_cont(kind, pad, pad1, attrs),
        }
    }

    fn leaf(&self, kind: &str, pad: &str, attrs: &ClarkAttrs, text: &str) -> String {
        let in_player = self
            .stack
            .last()
            .is_some_and(|f| f.kind == "player");
        match self.dialect {
            Dialect::SwiftUi => swift_leaf(kind, pad, attrs, text, in_player),
            Dialect::Compose => compose_leaf(kind, pad, attrs, text, in_player),
        }
    }
}

impl UiRender for TextTarget {
    fn channel(&self) -> &str {
        match self.dialect {
            Dialect::SwiftUi => "ui-swiftui",
            Dialect::Compose => "ui-compose",
        }
    }

    fn open(&mut self, kind: &str, attrs: &ClarkAttrs, handler: &Option<Node>) {
        let pad = Self::ind(self.stack.len());
        let pad1 = Self::ind(self.stack.len() + 1);
        if let Some(parent) = self.stack.last_mut() {
            let sep = if parent.had {
                "\n".to_string()
            } else {
                parent.first.clone()
            };
            parent.had = true;
            self.emit(&sep);
        }
        let mut frame = TextFrame {
            kind: kind.to_string(),
            pad: pad.clone(),
            attrs: attrs.clone(),
            text: String::new(),
            had: false,
            container: false,
            first: " {\n".to_string(),
            close_had: format!("\n{pad}}}"),
            close_empty: " { }".to_string(),
            post: None,
        };
        if let Some(c) = self.cont(kind, &pad, &pad1, attrs) {
            frame.container = true;
            frame.first = c.first.unwrap_or_else(|| " {\n".to_string());
            frame.close_had = c.close_had.unwrap_or_else(|| format!("\n{pad}}}"));
            frame.close_empty = c.close_empty.unwrap_or_else(|| " { }".to_string());
            frame.post = c.post;
            self.emit(&c.head);
        }
        self.stack.push(frame);
        if let Ok(()) = (|| -> Result<(), SaxError> {
            let frag = self.take();
            deliver_text(handler, self.channel(), &frag)
        })() {}
    }

    fn text(&mut self, text: &str) {
        if let Some(f) = self.stack.last_mut() {
            f.text.push_str(text);
        }
    }

    fn close(&mut self, _kind: &str, handler: &Option<Node>) {
        let Some(frame) = self.stack.pop() else {
            return;
        };
        if frame.container {
            let close = if frame.had {
                frame.close_had
            } else {
                frame.close_empty
            };
            self.emit(&close);
            if let Some(post) = frame.post {
                self.emit(&post);
            }
        } else {
            let line = self.leaf(&frame.kind, &frame.pad, &frame.attrs, &frame.text);
            self.emit(&line);
        }
        let _ = (|| -> Result<(), SaxError> {
            let frag = self.take();
            deliver_text(handler, self.channel(), &frag)
        })();
    }

    fn top_kind(&self) -> Option<String> {
        self.stack.last().map(|f| f.kind.clone())
    }
}

// ── HTML event target ──────────────────────────────────────────────────────

const XHTML: &str = "http://www.w3.org/1999/xhtml";

#[derive(Debug, Clone)]
struct HtmlFrame {
    kind: String,
    text: String,
    closes: Vec<&'static str>,
    leaf: bool,
}

struct HtmlTarget {
    stack: Vec<HtmlFrame>,
    swap_runtime: bool,
    player_runtime: bool,
    vis_runtime: bool,
}

impl HtmlTarget {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            swap_runtime: false,
            player_runtime: false,
            vis_runtime: false,
        }
    }

    fn start(handler: &Option<Node>, ln: &str, pairs: &[(&str, &str)]) {
        let list = crate::util::attr_list("", "", pairs);
        let _ = fwd_start(handler, XHTML, ln, ln, &list);
    }

    fn end(handler: &Option<Node>, ln: &str) {
        let _ = fwd_end(handler, XHTML, ln, ln);
    }

    fn text(handler: &Option<Node>, t: &str) {
        if !t.is_empty() {
            let _ = fwd_chars(handler, t);
        }
    }

    fn inline(handler: &Option<Node>, ln: &str, t: &str) {
        Self::start(handler, ln, &[]);
        Self::text(handler, t);
        Self::end(handler, ln);
    }

    fn id_attr<'a>(id: &'a str, out: &mut Vec<(&'a str, &'a str)>) {
        if !id.is_empty() {
            out.push(("id", id));
        }
    }
}

impl UiRender for HtmlTarget {
    fn channel(&self) -> &str {
        "ui-html"
    }

    fn open(&mut self, kind: &str, attrs: &ClarkAttrs, handler: &Option<Node>) {
        self.stack.push(HtmlFrame {
            kind: kind.to_string(),
            text: String::new(),
            closes: Vec::new(),
            leaf: false,
        });
        let h = handler;
        if h.is_none() {
            return;
        }
        let title = attr_clark(attrs, "title");
        let id = attr_clark(attrs, "id");
        let mut idp: Vec<(&str, &str)> = Vec::new();
        Self::id_attr(&id, &mut idp);
        let frame_index = self.stack.len() - 1;
        match kind {
            "swap" => {
                let for_ = attr_clark(attrs, "for");
                let mode = {
                    let m = attr_clark(attrs, "mode");
                    if m.is_empty() {
                        "replace".to_string()
                    } else {
                        m
                    }
                };
                if !self.swap_runtime {
                    self.swap_runtime = true;
                    Self::start(h, "script", &[]);
                    Self::end(h, "script");
                }
                Self::start(
                    h,
                    "template",
                    &[("data-axa-swap", &for_), ("data-axa-mode", &mode)],
                );
                self.stack[frame_index].closes = vec!["template"];
            }
            "app" => {
                Self::start(h, "html", &[("lang", "en")]);
                Self::start(h, "head", &[]);
                Self::inline(h, "title", &title);
                Self::start(
                    h,
                    "meta",
                    &[("name", "viewport"), ("content", "width=device-width,initial-scale=1")],
                );
                Self::end(h, "meta");
                Self::start(h, "style", &[]);
                let theme = attr_clark(attrs, "theme");
                let css = html_theme_css(&theme);
                Self::text(h, css);
                Self::end(h, "style");
                Self::end(h, "head");
                Self::start(h, "body", &[]);
                self.stack[frame_index].closes = vec!["body", "html"];
            }
            "section" => {
                Self::start(h, "section", &idp);
                Self::inline(h, "h2", &title);
                self.stack[frame_index].closes = vec!["section"];
            }
            "navigate" => {
                let to = attr_clark(attrs, "to");
                let mut p = vec![("href", to.as_str())];
                p.extend(idp);
                Self::start(h, "a", &p);
                Self::text(h, &title);
                self.stack[frame_index].closes = vec!["a"];
            }
            "button" => {
                Self::start(h, "button", &idp);
                Self::text(h, &title);
                self.stack[frame_index].closes = vec!["button"];
            }
            "image" => {
                let mut p = vec![("src", title.as_str()), ("alt", title.as_str())];
                p.extend(idp);
                Self::start(h, "img", &p);
            }
            "asyncimage" => {
                let url = attr_clark(attrs, "url");
                let mut p = vec![("src", url.as_str()), ("alt", "")];
                p.extend(idp);
                Self::start(h, "img", &p);
            }
            "audio" => {
                let src = {
                    let s = attr_clark(attrs, "src");
                    if s.is_empty() {
                        title.clone()
                    } else {
                        s
                    }
                };
                let loop_ = attr_clark(attrs, "loop");
                let mut p = vec![("src", src.as_str()), ("controls", "controls"), ("preload", "metadata")];
                if !loop_.is_empty() {
                    p.push(("loop", "loop"));
                }
                p.extend(idp);
                Self::start(h, "audio", &p);
                self.stack[frame_index].closes = vec!["audio"];
            }
            "player" => {
                let mut p = vec![("class", "player"), ("data-axa-player", "1")];
                if !title.is_empty() {
                    p.push(("aria-label", title.as_str()));
                }
                p.extend(idp);
                Self::start(h, "figure", &p);
                self.stack[frame_index].closes = vec!["figure"];
            }
            "equalizer" => {
                let bars = eq_bars(attrs).to_string();
                let mode = eq_mode(attrs);
                let mut p = vec![
                    ("data-axa-eq", "1"),
                    ("data-bars", bars.as_str()),
                    ("data-mode", mode),
                    ("aria-hidden", "true"),
                ];
                p.extend(idp);
                Self::start(h, "canvas", &p);
                self.stack[frame_index].closes = vec!["canvas"];
                self.stack[frame_index].leaf = true;
            }
            "visualizer" => {
                let mode = vis_mode(attrs);
                let mut p = vec![
                    ("class", "vis"),
                    ("data-axa-vis", "1"),
                    ("data-mode", mode),
                    ("aria-hidden", "true"),
                ];
                p.extend(idp);
                Self::start(h, "canvas", &p);
                self.stack[frame_index].closes = vec!["canvas"];
                self.stack[frame_index].leaf = true;
            }
            "code" | "output" => {
                let lang_raw = attr_clark(attrs, "lang");
                let lang = if kind == "code"
                    && !lang_raw.is_empty()
                    && lang_raw.len() <= 24
                    && lang_raw
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '#' | '.' | '_' | '-'))
                {
                    lang_raw.to_ascii_lowercase()
                } else {
                    String::new()
                };
                if kind == "code" {
                    let mut p = vec![("class", "code")];
                    if !lang.is_empty() {
                        p.push(("data-lang", lang.as_str()));
                    }
                    p.extend(idp);
                    Self::start(h, "pre", &p);
                    let cls = if lang.is_empty() {
                        "code".to_string()
                    } else {
                        format!("lang-{lang}")
                    };
                    Self::start(h, "code", &[("class", cls.as_str())]);
                    self.stack[frame_index].closes = vec!["code", "pre"];
                } else {
                    let state = match attr_clark(attrs, "state").as_str() {
                        "ok" | "err" => attr_clark(attrs, "state"),
                        _ => "running".to_string(),
                    };
                    let mut p = vec![("class", "output"), ("data-state", state.as_str())];
                    p.extend(idp);
                    Self::start(h, "pre", &p);
                    Self::start(h, "code", &[("class", "output")]);
                    self.stack[frame_index].closes = vec!["code", "pre"];
                }
                self.stack[frame_index].leaf = true;
            }
            "diff" => {
                let adds = attr_clark(attrs, "adds");
                let dels = attr_clark(attrs, "dels");
                let file = {
                    let f = attr_clark(attrs, "file");
                    if f.is_empty() {
                        title.clone()
                    } else {
                        f
                    }
                };
                let adds_ok = if (1..=7).contains(&adds.len()) && adds.bytes().all(|b| b.is_ascii_digit()) {
                    adds.clone()
                } else {
                    String::new()
                };
                let dels_ok = if (1..=7).contains(&dels.len()) && dels.bytes().all(|b| b.is_ascii_digit()) {
                    dels.clone()
                } else {
                    String::new()
                };
                let mut p = vec![
                    ("class", "diff"),
                    ("data-file", file.as_str()),
                    ("data-adds", adds_ok.as_str()),
                    ("data-dels", dels_ok.as_str()),
                ];
                p.extend(idp);
                Self::start(h, "div", &p);
                self.stack[frame_index].closes = vec!["div"];
            }
            "gate" => {
                let gid = attr_clark(attrs, "id");
                let state = match attr_clark(attrs, "state").as_str() {
                    "approved" => "approved",
                    "denied" => "denied",
                    "auto" => "auto",
                    _ => "pending",
                };
                let mut p = vec![
                    ("class", "gate"),
                    ("data-gate", gid.as_str()),
                    ("data-state", state),
                ];
                p.extend(idp);
                Self::start(h, "article", &p);
                Self::start(h, "header", &[]);
                Self::inline(h, "h2", &title);
                Self::start(h, "span", &[("class", "badge")]);
                let k = attr_clark(attrs, "kind");
                Self::text(h, if k.is_empty() { "approval" } else { &k });
                Self::end(h, "span");
                Self::end(h, "header");
                self.stack[frame_index].closes = vec!["article"];
            }
            "searchable" => {
                let mut p = vec![("type", "search")];
                p.extend(idp);
                Self::start(h, "input", &p);
            }
            "form" => {
                let method = attr_clark(attrs, "method");
                let action = attr_clark(attrs, "action");
                let mut p = Vec::new();
                if !method.is_empty() {
                    p.push(("method", method.as_str()));
                }
                if !action.is_empty() {
                    p.push(("action", action.as_str()));
                }
                p.extend(idp);
                Self::start(h, "form", &p);
                self.stack[frame_index].closes = vec!["form"];
            }
            "select" => {
                let name = attr_clark(attrs, "name");
                let mut p = Vec::new();
                if !name.is_empty() {
                    p.push(("name", name.as_str()));
                }
                p.extend(idp);
                Self::start(h, "select", &p);
                self.stack[frame_index].closes = vec!["select"];
            }
            "field" => {
                if attr_clark(attrs, "type") == "multiline" {
                    let name = attr_clark(attrs, "name");
                    let placeholder = attr_clark(attrs, "placeholder");
                    let mut p = Vec::new();
                    if !name.is_empty() {
                        p.push(("name", name.as_str()));
                    }
                    if !placeholder.is_empty() {
                        p.push(("placeholder", placeholder.as_str()));
                    }
                    let rows = {
                        let r = attr_clark(attrs, "lines");
                        if (1..=2).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_digit()) {
                            r.parse::<u32>().ok().filter(|v| *v > 0).unwrap_or(4)
                        } else {
                            4
                        }
                    }
                    .to_string();
                    p.push(("rows", rows.as_str()));
                    p.extend(idp);
                    Self::start(h, "textarea", &p);
                    self.stack[frame_index].closes = vec!["textarea"];
                    self.stack[frame_index].leaf = true;
                    self.stack[frame_index].text = attr_clark(attrs, "value");
                } else {
                    let ty = match attr_clark(attrs, "type").as_str() {
                        "" => "text".to_string(),
                        "secure" => "password".to_string(),
                        "toggle" => "checkbox".to_string(),
                        other => other.to_string(),
                    };
                    let mut p = vec![("type", ty.as_str())];
                    let name = attr_clark(attrs, "name");
                    let value = attr_clark(attrs, "value");
                    let placeholder = attr_clark(attrs, "placeholder");
                    let min = attr_clark(attrs, "min");
                    let max = attr_clark(attrs, "max");
                    if !name.is_empty() {
                        p.push(("name", name.as_str()));
                    }
                    if !value.is_empty() {
                        p.push(("value", value.as_str()));
                    }
                    if !placeholder.is_empty() {
                        p.push(("placeholder", placeholder.as_str()));
                    }
                    if !min.is_empty() {
                        p.push(("min", min.as_str()));
                    }
                    if !max.is_empty() {
                        p.push(("max", max.as_str()));
                    }
                    p.extend(idp);
                    Self::start(h, "input", &p);
                }
            }
            "option" => {
                let value = attr_clark(attrs, "value");
                let selected = attr_clark(attrs, "selected");
                let mut p = Vec::new();
                if !value.is_empty() {
                    p.push(("value", value.as_str()));
                }
                if !selected.is_empty() {
                    p.push(("selected", "selected"));
                }
                Self::start(h, "option", &p);
                self.stack[frame_index].closes = vec!["option"];
                self.stack[frame_index].leaf = true;
            }
            "cell" => {
                let header = attr_clark(attrs, "header");
                let tag = if header.is_empty() { "td" } else { "th" };
                Self::start(h, tag, &idp);
                self.stack[frame_index].closes = vec![if tag == "td" { "td" } else { "th" }];
            }
            k if html_tag(k).is_some() => {
                let (tag, static_attrs) = html_tag(k).unwrap();
                let mut p: Vec<(&str, &str)> = static_attrs.to_vec();
                p.extend(idp);
                Self::start(h, tag, &p);
                self.stack[frame_index].closes = vec![tag];
            }
            k if html_leaf(k).is_some() => {
                let (tag, static_attrs) = html_leaf(k).unwrap();
                if k == "markdown" && !self.swap_runtime {
                    self.swap_runtime = true;
                    Self::start(h, "script", &[]);
                    Self::end(h, "script");
                }
                let mut p: Vec<(&str, &str)> = static_attrs.to_vec();
                p.extend(idp);
                Self::start(h, tag, &p);
                self.stack[frame_index].closes = vec![tag];
                self.stack[frame_index].leaf = true;
            }
            _ => {}
        }
        if kind == "cell" || kind == "alert" {
            self.stack[frame_index].leaf = true;
        }
    }

    fn text(&mut self, text: &str) {
        if let Some(f) = self.stack.last_mut() {
            f.text.push_str(text);
        }
    }

    fn close(&mut self, _kind: &str, handler: &Option<Node>) {
        let Some(f) = self.stack.pop() else {
            return;
        };
        if handler.is_none() {
            return;
        }
        if f.kind == "diff" {
            let mut lines: Vec<&str> = f.text.split('\n').collect();
            if lines.last().is_some_and(|l| l.is_empty()) {
                lines.pop();
            }
            for line in lines {
                let cls = if line.starts_with("---") || line.starts_with("+++") {
                    "d-meta"
                } else if line.starts_with("@@") {
                    "d-hunk"
                } else if line.starts_with('+') {
                    "d-add"
                } else if line.starts_with('-') {
                    "d-del"
                } else {
                    "d-ctx"
                };
                let class = format!("dl {cls}");
                Self::start(handler, "span", &[("class", class.as_str())]);
                Self::text(handler, line);
                Self::end(handler, "span");
            }
        } else if f.leaf {
            Self::text(handler, &f.text);
        }
        for tag in f.closes.iter().rev() {
            Self::end(handler, tag);
        }
    }

    fn top_kind(&self) -> Option<String> {
        self.stack.last().map(|f| f.kind.clone())
    }
}

fn html_tag(kind: &str) -> Option<(&'static str, &'static [(&'static str, &'static str)])> {
    Some(match kind {
        "scene" => ("main", &[]),
        "list" => ("ul", &[]),
        "row" | "item" => ("li", &[]),
        "column" => ("div", &[("class", "column")]),
        "hstack" => ("div", &[("class", "hstack")]),
        "vstack" => ("div", &[("class", "vstack")]),
        "stack" => ("div", &[("class", "stack")]),
        "grid" => ("div", &[("class", "grid")]),
        "card" => ("article", &[]),
        "button" => ("button", &[]),
        "toolbar" => ("nav", &[]),
        "sheet" => ("dialog", &[]),
        "alert" => ("div", &[("role", "alert")]),
        "table" => ("table", &[]),
        "tr" => ("tr", &[]),
        _ => return None,
    })
}

fn html_leaf(kind: &str) -> Option<(&'static str, &'static [(&'static str, &'static str)])> {
    Some(match kind {
        "text" => ("p", &[]),
        "markdown" => ("div", &[("class", "md"), ("data-axa-md", "1")]),
        "label" => ("span", &[("class", "label")]),
        "badge" => ("span", &[("class", "badge")]),
        "progress" => ("progress", &[]),
        "sparkline" => ("canvas", &[("class", "sparkline")]),
        "style" => ("style", &[]),
        _ => return None,
    })
}

fn html_theme_css(name: &str) -> &'static str {
    let n = if !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && name.as_bytes()[0].is_ascii_alphanumeric()
    {
        name
    } else {
        "material"
    };
    match n {
        // Theme files are shared data under the Perl tree; the most common
        // sheet is embedded so the binary stays self-contained.
        "material" => include_str!("../../../../perl-lib/Amin/UI/Target/HTML/themes/material.css"),
        _ => include_str!("../../../../perl-lib/Amin/UI/Target/HTML/themes/material.css"),
    }
}

/// Build the built-in target for a `ui_os` / dialect class.
#[must_use]
pub fn builtin_target(ui_os: &str, dialect_class: Option<&str>) -> Option<Box<dyn UiRender>> {
    match ui_os {
        "ios" => Some(Box::new(TextTarget::new(Dialect::SwiftUi))),
        "android" => Some(Box::new(TextTarget::new(Dialect::Compose))),
        "html" => Some(Box::new(HtmlTarget::new())),
        _ => dialect_class.and_then(|c| {
            if c.ends_with("SwiftUI") {
                Some(Box::new(TextTarget::new(Dialect::SwiftUi)) as Box<dyn UiRender>)
            } else if c.ends_with("Compose") {
                Some(Box::new(TextTarget::new(Dialect::Compose)))
            } else if c.ends_with("HTML") {
                Some(Box::new(HtmlTarget::new()))
            } else {
                None
            }
        }),
    }
}

/// The closed-world UI guard.
pub struct UiGuard {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    skip: usize,
}

impl UiGuard {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            skip: 0,
        }
    }
}

impl Filter for UiGuard {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.skip = 0;
        if let Some(h) = &self.handler {
            return h.borrow_mut().start_document();
        }
        Ok(())
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if self.skip > 0 {
            self.skip += 1;
            return Ok(());
        }
        if uri == UI_NS && !KINDS.contains(&local_name) {
            if let Some(log) = &self.log {
                log.error(&format!(
                    "[ui/guard] <ui:{local_name}> is not in the closed-world ui: vocabulary — subtree dropped"
                ));
            }
            self.skip = 1;
            return Ok(());
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.skip > 0 {
            return Ok(());
        }
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if self.skip > 0 {
            self.skip -= 1;
            return Ok(());
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

/// One `ui:` element filter, bound to a kind.
pub struct UiElementFilter {
    handler: Option<Node>,
    kind: &'static str,
    render: Option<SharedRender>,
}

impl UiElementFilter {
    /// Build a filter for `kind`.
    #[must_use]
    pub fn new(kind: &'static str, args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            kind,
            render: shared_render(args),
        }
    }

    fn is_mine(&self, uri: &str, local: &str) -> bool {
        uri == UI_NS && local == self.kind
    }
}

impl Filter for UiElementFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if let Some(r) = &self.render {
            if self.is_mine(uri, local_name) {
                let clark = ClarkAttrs::from(atts);
                r.borrow_mut().open(self.kind, &clark, &self.handler);
            }
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if let Some(r) = &self.render {
            let mine = r
                .borrow()
                .top_kind()
                .is_some_and(|k| k == self.kind);
            if mine {
                r.borrow_mut().text(ch);
            }
        }
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let render = self.render.clone();
        let mine = render
            .as_ref()
            .is_some_and(|_| self.is_mine(uri, local_name));
        let ret = fwd_end(&self.handler, uri, local_name, q_name);
        if mine {
            if let Some(r) = &render {
                r.borrow_mut().close(self.kind, &self.handler);
            }
        }
        ret
    }
}

/// Register UI Guard and every element filter class (one generic constructor
/// per kind; candidate target matching is handled by the gate).
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Filter::UI::Guard",
        None,
        Box::new(|a| Box::new(UiGuard::new(&a))),
    );
    for kind in KINDS {
        let class = format!("Amin::Filter::UI::Element::{}", camel(kind));
        let k = kind_static(kind);
        reg.register(class, None, Box::new(move |a| Box::new(UiElementFilter::new(k, &a))));
    }
}

fn kind_static(kind: &str) -> &'static str {
    KINDS
        .iter()
        .copied()
        .find(|k| *k == kind)
        .unwrap_or("app")
}

fn camel(kind: &str) -> String {
    match kind {
        "app" => "App".into(),
        "scene" => "Scene".into(),
        "list" => "List".into(),
        "row" => "Row".into(),
        "column" => "Column".into(),
        "hstack" => "HStack".into(),
        "vstack" => "VStack".into(),        "stack" => "Stack".into(),
        "grid" => "Grid".into(),
        "section" => "Section".into(),
        "card" => "Card".into(),
        "progress" => "Progress".into(),
        "alert" => "Alert".into(),
        "sheet" => "Sheet".into(),
        "toolbar" => "Toolbar".into(),
        "searchable" => "Searchable".into(),
        "item" => "Item".into(),
        "label" => "Label".into(),
        "text" => "Text".into(),
        "markdown" => "Markdown".into(),
        "badge" => "Badge".into(),
        "sparkline" => "Sparkline".into(),
        "button" => "Button".into(),
        "navigate" => "Navigate".into(),
        "image" => "Image".into(),
        "asyncimage" => "AsyncImage".into(),
        "swap" => "Swap".into(),
        "audio" => "Audio".into(),
        "form" => "Form".into(),
        "field" => "Field".into(),
        "select" => "Select".into(),
        "option" => "Option".into(),
        "table" => "Table".into(),
        "tr" => "Tr".into(),
        "cell" => "Cell".into(),
        "style" => "Style".into(),
        "player" => "Player".into(),
        "equalizer" => "Equalizer".into(),
        "visualizer" => "Visualizer".into(),
        "code" => "Code".into(),
        "diff" => "Diff".into(),
        "output" => "Output".into(),
        "gate" => "Gate".into(),
        other => other.into(),
    }
}
