use std::collections::HashMap;

use crate::core::{EmbeddedFile, ParsedSample, PdfAnalysis, SuspiciousStream};
use crate::layers::evidence::common::{bytes_starts_with_ci, extract_urls_from_bytes, is_url_char, find_all_bytes_ci, bytes_contains_ci, decompress_flate, shannon_entropy, detect_shellcode_pattern, extract_line_around, MAX_FULL_PARSE_SIZE, extract_pdf_ttps};

// PDF Parser (lightweight string/heuristic scanning)
// ============================================================================

pub fn parse_pdf_stub(bytes: &[u8]) -> ParsedSample {
    // Extract JavaScript references from bytes directly
    let mut javascript = Vec::new();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes_starts_with_ci(&bytes[i..], b"/js")
            || bytes_starts_with_ci(&bytes[i..], b"/javascript")
        {
            let search_end = (i + 200).min(bytes.len());
            if let Some(rel_start) = bytes[i..search_end].iter().position(|&b| b == b'(') {
                let abs_start = i + rel_start + 1;
                let mut depth = 1;
                let mut j = abs_start;
                while j < bytes.len() && depth > 0 {
                    match bytes[j] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    if depth > 0 {
                        j += 1;
                    }
                }
                if depth == 0 {
                    let snippet = &bytes[abs_start..j];
                    if !snippet.is_empty() && snippet.len() < 500 {
                        if let Ok(s) = std::str::from_utf8(snippet) {
                            javascript.push(s.to_string());
                        }
                    }
                }
            }
        }
        i += 1;
    }
    javascript.truncate(10);

    // Extract URLs from bytes directly
    let mut urls = extract_urls_from_bytes(bytes);

    // Also find URI objects: /URI (http://...)
    let mut uri_pos = 0;
    while uri_pos + 4 < bytes.len() {
        if bytes_starts_with_ci(&bytes[uri_pos..], b"/uri") {
            let search_end = (uri_pos + 200).min(bytes.len());
            let mut j = uri_pos + 4;
            while j + 7 < search_end {
                if &bytes[j..j + 7] == b"http://"
                    || (j + 8 < search_end && &bytes[j..j + 8] == b"https://")
                {
                    let start = j;
                    j += if bytes[j + 4] == b's' { 8 } else { 7 };
                    while j < bytes.len() && is_url_char(bytes[j]) {
                        j += 1;
                    }
                    if let Ok(url) = std::str::from_utf8(&bytes[start..j]) {
                        urls.push(url.to_string());
                    }
                    break;
                }
                j += 1;
            }
        }
        uri_pos += 1;
    }
    urls.sort();
    urls.dedup();
    urls.truncate(20);

    // Check for embedded file indicators
    let mut embedded_files = Vec::new();

    // Detect suspicious streams
    let mut suspicious_streams = Vec::new();
    let stream_markers = find_all_bytes_ci(bytes, b"stream");
    for (idx, &start) in stream_markers.iter().enumerate() {
        if start + 6 >= bytes.len() {
            continue;
        }
        if let Some(rel_end) = find_all_bytes_ci(&bytes[start + 6..], b"endstream").first() {
            let endstream_pos = start + 6 + rel_end;
            let data_start = skip_pdf_eol(bytes, start + 6);
            let mut data_end = endstream_pos;
            while data_end > data_start
                && (bytes[data_end - 1] == b'\n' || bytes[data_end - 1] == b'\r')
            {
                data_end -= 1;
            }
            if data_end <= data_start {
                continue;
            }
            let stream_data = &bytes[data_start..data_end];
            let stream_len = stream_data.len();
            if stream_len > 10 {
                let is_flate = find_pdf_dict_before(bytes, start)
                    .is_some_and(|dict_start| bytes_contains_ci(&bytes[dict_start..start], b"/flatedecode"));
                if is_flate {
                    if let Ok(decompressed) = decompress_flate(stream_data) {
                        let decompressed_lower =
                            String::from_utf8_lossy(&decompressed).to_ascii_lowercase();
                        for keyword in ["javascript", "function", "eval", "app.launchurl"] {
                            if decompressed_lower.contains(keyword) {
                                let mut search_start = 0;
                                while let Some(pos) =
                                    decompressed_lower[search_start..].find(keyword)
                                {
                                    let abs_pos = search_start + pos;
                                    let snippet_start = abs_pos.saturating_sub(30);
                                    let snippet_end = (abs_pos + keyword.len() + 100)
                                        .min(decompressed.len());
                                    let snippet = String::from_utf8_lossy(
                                        &decompressed[snippet_start..snippet_end],
                                    );
                                    javascript.push(snippet.to_string());
                                    search_start = abs_pos + keyword.len();
                                }
                            }
                        }
                        let entropy = shannon_entropy(&decompressed);
                        if entropy > 6.5 {
                            suspicious_streams.push(SuspiciousStream {
                                id: idx as u32,
                                size: decompressed.len(),
                                entropy,
                                has_shellcode_pattern: detect_shellcode_pattern(&decompressed),
                                file_offset: (data_start) as u64,
                            });
                        }
                    } else {
                        let entropy = shannon_entropy(stream_data);
                        if entropy > 6.5 {
                            suspicious_streams.push(SuspiciousStream {
                                id: idx as u32,
                                size: stream_len,
                                entropy,
                                has_shellcode_pattern: detect_shellcode_pattern(stream_data),
                                file_offset: (data_start) as u64,
                            });
                        }
                    }
                } else {
                    let entropy = shannon_entropy(stream_data);
                    if entropy > 6.5 {
                        suspicious_streams.push(SuspiciousStream {
                            id: idx as u32,
                            size: stream_len,
                            entropy,
                            has_shellcode_pattern: detect_shellcode_pattern(stream_data),
                            file_offset: (data_start) as u64,
                        });
                    }
                }
            }
        }
    }
    javascript.truncate(10);
    suspicious_streams.truncate(20);

    // Object count: count " obj" patterns
    let mut object_count = find_all_bytes_ci(bytes, b" obj").len();

    // OpenAction extraction: find /OpenAction references
    let mut open_actions = Vec::new();
    let mut oa_pos = 0;
    while oa_pos + 11 < bytes.len() {
        if bytes_starts_with_ci(&bytes[oa_pos..], b"/openaction") {
            let line = extract_line_around(bytes, oa_pos);
            if let Ok(s) = std::str::from_utf8(line) {
                open_actions.push(s.trim().to_string());
            }
            oa_pos += line.len().max(1);
        } else {
            oa_pos += 1;
        }
    }
    open_actions.truncate(10);

    // Try object-tree parsing for richer extraction (gated by size)
    if bytes.len() <= MAX_FULL_PARSE_SIZE {
        if let Some(tree) = parse_pdf_object_tree(bytes) {
            object_count = tree.objects.len();

            // Find catalog from trailer /Root
            if let Some(root_ref) = tree.trailer.get("Root") {
                if let Some(catalog) = resolve_pdf_ref(&tree, root_ref) {
                    if let Some(catalog_dict) = as_pdf_dict(&catalog) {
                        // Extract OpenAction
                        if let Some(open_action) = catalog_dict.get("OpenAction") {
                            let action = resolve_pdf_ref(&tree, open_action)
                                .unwrap_or_else(|| open_action.clone());
                            let desc = object_to_string(&action);
                            if !open_actions.contains(&desc) {
                                open_actions.push(desc);
                            }
                        }

                        // Extract EmbeddedFiles
                        if let Some(names) = catalog_dict.get("Names") {
                            let names_resolved =
                                resolve_pdf_ref(&tree, names).unwrap_or_else(|| names.clone());
                            if let Some(names_dict) = as_pdf_dict(&names_resolved) {
                                if let Some(emb_ref) = names_dict.get("EmbeddedFiles") {
                                    let emb_resolved = resolve_pdf_ref(&tree, emb_ref)
                                        .unwrap_or_else(|| emb_ref.clone());
                                    if let Some(emb_dict) = as_pdf_dict(&emb_resolved) {
                                        walk_embedded_files(&tree, emb_dict, &mut embedded_files);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Walk object tree for JavaScript actions
            let js_objects: Vec<PdfObject> = tree.objects.values().cloned().collect();
            for obj in &js_objects {
                if let Some(desc) = extract_javascript_from_object(&tree, obj) {
                    if !javascript.contains(&desc) {
                        javascript.push(desc);
                    }
                }
            }

            javascript.truncate(10);
            open_actions.truncate(10);
            embedded_files.truncate(20);
        }
    }

    let has_embedded_javascript = !javascript.is_empty() || bytes_contains_ci(bytes, b"/javascript");

    let jbig2_detected = bytes_contains_ci(bytes, b"/JBIG2Decode");
    let u3d_detected = bytes_contains_ci(bytes, b"/U3D");
    let swf_embedded = bytes_contains_ci(bytes, b".swf")
        || bytes_contains_ci(bytes, b"application/x-shockwave-flash")
        || embedded_files.iter().any(|f| f.name.to_ascii_lowercase().ends_with(".swf"));

    let mut analysis = PdfAnalysis {
        javascript,
        embedded_files,
        suspicious_streams,
        urls,
        open_actions,
        has_embedded_javascript,
        object_count,
        llm_assessment: None,
        static_ttps: Vec::new(),
        jbig2_detected,
        u3d_detected,
        swf_embedded,
    };
    analysis.static_ttps = extract_pdf_ttps(&analysis);
    ParsedSample::Pdf(analysis)
}

fn find_pdf_dict_before(bytes: &[u8], pos: usize) -> Option<usize> {
    (0..pos.saturating_sub(1))
        .rev()
        .find(|&i| &bytes[i..i + 2] == b"<<")
}

fn skip_pdf_eol(data: &[u8], mut pos: usize) -> usize {
    while pos < data.len() && (data[pos] == b'\n' || data[pos] == b'\r') {
        pos += 1;
    }
    pos
}
// PDF Object Tree Parser
// ============================================================================

#[derive(Debug, Clone)]
enum PdfObject {
    Null,
    Bool(bool),
    Number(f64),
    String(Vec<u8>),
    Name(String),
    Array(Vec<PdfObject>),
    Dictionary(HashMap<String, PdfObject>),
    Stream { dict: HashMap<String, PdfObject>, data: Vec<u8> },
    IndirectRef { obj_num: u32, gen_num: u32 },
}

#[derive(Debug, Clone)]
struct PdfObjectTree {
    objects: HashMap<(u32, u32), PdfObject>,
    trailer: HashMap<String, PdfObject>,
}

struct PdfObjParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PdfObjParser<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn skip_ws(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len() && self.bytes[self.pos] == b'%' {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' && self.bytes[self.pos] != b'\r' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn consume(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied();
        if b.is_some() {
            self.pos += 1;
        }
        b
    }

    fn match_keyword(&mut self, kw: &[u8]) -> bool {
        self.skip_ws();
        if self.pos + kw.len() <= self.bytes.len() && &self.bytes[self.pos..self.pos + kw.len()] == kw {
            let after = self.pos + kw.len();
            if after < self.bytes.len() && self.bytes[after].is_ascii_alphabetic() {
                return false;
            }
            self.pos = after;
            true
        } else {
            false
        }
    }

    fn parse_number(&mut self) -> Option<f64> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_digit() || b == b'.' || b == b'+' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return None;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        s.parse::<f64>().ok()
    }

    fn parse_number_or_ref(&mut self) -> Option<PdfObject> {
        let num1 = self.parse_number()?;
        self.skip_ws();
        let saved = self.pos;
        if let Some(num2) = self.parse_number() {
            self.skip_ws();
            if self.match_keyword(b"R") {
                return Some(PdfObject::IndirectRef {
                    obj_num: num1 as u32,
                    gen_num: num2 as u32,
                });
            }
        }
        self.pos = saved;
        Some(PdfObject::Number(num1))
    }

    fn parse_name(&mut self) -> Option<PdfObject> {
        if self.consume()? != b'/' {
            return None;
        }
        let mut s = String::new();
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() || b == b'/' || b == b'[' || b == b']' || b == b'<' || b == b'>' || b == b'(' || b == b')' {
                break;
            }
            if b == b'#' {
                self.consume();
                let h1 = self.consume()?;
                let h2 = self.consume()?;
                let tmp = [h1, h2];
                let hex = std::str::from_utf8(&tmp).ok()?;
                let byte = u8::from_str_radix(hex, 16).ok()?;
                s.push(byte as char);
            } else {
                s.push(self.consume()? as char);
            }
        }
        Some(PdfObject::Name(s))
    }

    fn parse_literal_string(&mut self) -> Option<PdfObject> {
        if self.consume()? != b'(' {
            return None;
        }
        let mut depth = 1;
        let mut result = Vec::new();
        while let Some(b) = self.consume() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                b'\\' => {
                    if let Some(next) = self.consume() {
                        match next {
                            b'n' => result.push(b'\n'),
                            b'r' => result.push(b'\r'),
                            b't' => result.push(b'\t'),
                            b'b' => result.push(b'\x08'),
                            b'f' => result.push(b'\x0C'),
                            b'(' => result.push(b'('),
                            b')' => result.push(b')'),
                            b'\\' => result.push(b'\\'),
                            b'\n' | b'\r' => {
                                if next == b'\r' && self.peek() == Some(b'\n') {
                                    self.consume();
                                }
                            }
                            _ => {
                                if next.is_ascii_digit() {
                                    let mut octal = vec![next];
                                    for _ in 0..2 {
                                        if let Some(d) = self.peek() {
                                            if d.is_ascii_digit() {
                                                if let Some(b) = self.consume() {
                                                    octal.push(b);
                                                } else {
                                                    break;
                                                }
                                            } else {
                                                break;
                                            }
                                        }
                                    }
                                    let val = u8::from_str_radix(std::str::from_utf8(&octal).ok()?, 8).ok()?;
                                    result.push(val);
                                } else {
                                    result.push(next);
                                }
                            }
                        }
                    }
                }
                _ => result.push(b),
            }
        }
        Some(PdfObject::String(result))
    }

    fn parse_hex_string(&mut self) -> Option<PdfObject> {
        if self.consume()? != b'<' {
            return None;
        }
        let mut hex = Vec::new();
        while let Some(b) = self.consume() {
            if b == b'>' {
                break;
            }
            if !b.is_ascii_hexdigit() {
                continue;
            }
            let h1 = b;
            let h2 = self.consume()?;
            if h2 == b'>' {
                let tmp = [h1, b'0'];
                let val = u8::from_str_radix(std::str::from_utf8(&tmp).ok()?, 16).ok()?;
                hex.push(val);
                break;
            }
            let tmp = [h1, h2];
            let val = u8::from_str_radix(std::str::from_utf8(&tmp).ok()?, 16).ok()?;
            hex.push(val);
        }
        Some(PdfObject::String(hex))
    }

    fn parse_array(&mut self) -> Option<PdfObject> {
        if self.consume()? != b'[' {
            return None;
        }
        let mut arr = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.consume();
                break;
            }
            if self.peek().is_none() {
                break;
            }
            arr.push(self.parse_obj()?);
        }
        Some(PdfObject::Array(arr))
    }

    fn parse_dictionary(&mut self) -> Option<PdfObject> {
        if self.consume()? != b'<' {
            return None;
        }
        if self.consume()? != b'<' {
            return None;
        }
        let mut dict = HashMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'>') && self.bytes.get(self.pos + 1) == Some(&b'>') {
                self.pos += 2;
                break;
            }
            if self.peek().is_none() {
                break;
            }
            let PdfObject::Name(key) = self.parse_obj()? else { return None };
            self.skip_ws();
            let value = self.parse_obj()?;
            dict.insert(key, value);
        }
        self.skip_ws();
        if self.match_keyword(b"stream") {
            if self.peek() == Some(b'\r') {
                self.consume();
            }
            if self.peek() == Some(b'\n') {
                self.consume();
            }
            let len = if let Some(PdfObject::Number(n)) = dict.get("Length") { *n as usize } else {
                let start = self.pos;
                if let Some(end) = find_endstream(self.bytes, self.pos) {
                    end - start
                } else {
                    self.bytes.len() - start
                }
            };
            let end = (self.pos + len).min(self.bytes.len());
            let data = self.bytes[self.pos..end].to_vec();
            self.pos = end;
            self.skip_ws();
            self.match_keyword(b"endstream");
            return Some(PdfObject::Stream { dict, data });
        }
        Some(PdfObject::Dictionary(dict))
    }

    fn parse_obj(&mut self) -> Option<PdfObject> {
        self.skip_ws();
        match self.peek()? {
            b'n' => {
                if self.match_keyword(b"null") {
                    Some(PdfObject::Null)
                } else {
                    None
                }
            }
            b't' => {
                if self.match_keyword(b"true") {
                    Some(PdfObject::Bool(true))
                } else {
                    None
                }
            }
            b'f' => {
                if self.match_keyword(b"false") {
                    Some(PdfObject::Bool(false))
                } else {
                    None
                }
            }
            b'(' => self.parse_literal_string(),
            b'<' => {
                if self.bytes.get(self.pos + 1) == Some(&b'<') {
                    self.parse_dictionary()
                } else {
                    self.parse_hex_string()
                }
            }
            b'[' => self.parse_array(),
            b'/' => self.parse_name(),
            b'0'..=b'9' | b'+' | b'-' | b'.' => self.parse_number_or_ref(),
            _ => None,
        }
    }
}

fn find_endstream(bytes: &[u8], start: usize) -> Option<usize> {
    (start..bytes.len().saturating_sub(9)).find(|&i| &bytes[i..i + 9] == b"endstream")
}

fn find_startxref(bytes: &[u8]) -> Option<usize> {
    let needle = b"startxref";
    (0..=bytes.len().saturating_sub(needle.len())).rev().find(|&i| &bytes[i..i + needle.len()] == needle)
}

fn parse_startxref_value(bytes: &[u8], startxref_pos: usize) -> Option<usize> {
    let mut p = PdfObjParser::new(bytes, startxref_pos + b"startxref".len());
    p.skip_ws();
    let num = p.parse_number()? as usize;
    Some(num)
}

#[allow(clippy::type_complexity)]
fn parse_traditional_xref(bytes: &[u8], offset: usize) -> Option<(HashMap<(u32, u32), usize>, HashMap<String, PdfObject>)> {
    let mut p = PdfObjParser::new(bytes, offset);
    p.skip_ws();
    if !p.match_keyword(b"xref") {
        return None;
    }
    p.skip_ws();

    let mut map = HashMap::new();
    loop {
        p.skip_ws();
        if p.match_keyword(b"trailer") {
            break;
        }
        if p.peek().is_none() {
            break;
        }
        let start_num = p.parse_number()? as u32;
        p.skip_ws();
        let count = p.parse_number()? as u32;
        for i in 0..count {
            p.skip_ws();
            let offset_val = p.parse_number()? as usize;
            p.skip_ws();
            let gen = p.parse_number()? as u32;
            p.skip_ws();
            if p.peek() == Some(b'n') || p.peek() == Some(b'f') {
                let flag = p.consume()?;
                if flag == b'n' {
                    map.insert((start_num + i, gen), offset_val);
                }
            } else {
                return None;
            }
        }
    }
    p.skip_ws();
    let PdfObject::Dictionary(trailer) = p.parse_obj()? else { return None };
    Some((map, trailer))
}

fn parse_object_at_offset(bytes: &[u8], offset: usize) -> Option<((u32, u32), PdfObject)> {
    let mut p = PdfObjParser::new(bytes, offset);
    p.skip_ws();
    let obj_num = p.parse_number()? as u32;
    p.skip_ws();
    let gen_num = p.parse_number()? as u32;
    p.skip_ws();
    if !p.match_keyword(b"obj") {
        return None;
    }
    p.skip_ws();
    let obj = p.parse_obj()?;
    Some(((obj_num, gen_num), obj))
}

fn scan_pdf_objects(bytes: &[u8], tree: &mut PdfObjectTree) {
    let mut pos = 0;
    while pos + 3 <= bytes.len() {
        if let Some(i) = bytes[pos..].windows(3).position(|w| w.eq_ignore_ascii_case(b"obj")) {
            let abs = pos + i;
            for try_pos in abs.saturating_sub(30)..=abs {
                if try_pos >= bytes.len() {
                    continue;
                }
                if let Some((key, obj)) = parse_object_at_offset(bytes, try_pos) {
                    tree.objects.insert(key, obj);
                    break;
                }
            }
            pos = abs + 3;
        } else {
            break;
        }
    }
}

fn scan_pdf_trailer(bytes: &[u8]) -> Option<HashMap<String, PdfObject>> {
    for pos in (0..=bytes.len().saturating_sub(7)).rev() {
        if bytes[pos..pos + 7].eq_ignore_ascii_case(b"trailer") {
            let mut p = PdfObjParser::new(bytes, pos + 7);
            p.skip_ws();
            if let Some(PdfObject::Dictionary(d)) = p.parse_obj() {
                return Some(d);
            }
        }
    }
    None
}

fn resolve_object_streams(tree: &mut PdfObjectTree, _bytes: &[u8]) {
    let objstm_keys: Vec<(u32, u32)> = tree.objects.iter()
        .filter_map(|(k, v)| {
            if let PdfObject::Stream { dict, .. } = v {
                if let Some(PdfObject::Name(t)) = dict.get("Type") {
                    if t == "ObjStm" {
                        return Some(*k);
                    }
                }
            }
            None
        })
        .collect();

    for key in objstm_keys {
        if let Some(PdfObject::Stream { dict, data }) = tree.objects.get(&key) {
            let mut decompressed = data.clone();
            if let Some(PdfObject::Name(filter)) = dict.get("Filter") {
                if filter == "FlateDecode" {
                    if let Ok(decoded) = decompress_flate(data) {
                        decompressed = decoded;
                    }
                }
            }
            if let Some(PdfObject::Number(n)) = dict.get("N") {
                let count = *n as usize;
                let mut pos = 0;
                let mut offsets = Vec::new();
                for _ in 0..count {
                    while pos < decompressed.len() && decompressed[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    let start_num = pos;
                    while pos < decompressed.len() && (decompressed[pos].is_ascii_digit() || decompressed[pos] == b'-' || decompressed[pos] == b'+') {
                        pos += 1;
                    }
                    let obj_num = std::str::from_utf8(&decompressed[start_num..pos]).ok().and_then(|s| s.parse::<u32>().ok());
                    while pos < decompressed.len() && decompressed[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    let start_off = pos;
                    while pos < decompressed.len() && (decompressed[pos].is_ascii_digit() || decompressed[pos] == b'-' || decompressed[pos] == b'+') {
                        pos += 1;
                    }
                    let offset = std::str::from_utf8(&decompressed[start_off..pos]).ok().and_then(|s| s.parse::<usize>().ok());
                    if let (Some(num), Some(off)) = (obj_num, offset) {
                        offsets.push((num, off));
                    }
                }
                let data_area_start = pos;
                for (obj_num, rel_offset) in offsets {
                    let abs_offset = data_area_start + rel_offset;
                    if abs_offset < decompressed.len() {
                        let mut p = PdfObjParser::new(&decompressed, abs_offset);
                        p.skip_ws();
                        if let Some(obj) = p.parse_obj() {
                            tree.objects.insert((obj_num, 0), obj);
                        }
                    }
                }
            }
        }
    }
}

fn parse_pdf_object_tree(bytes: &[u8]) -> Option<PdfObjectTree> {
    if bytes.len() > MAX_FULL_PARSE_SIZE {
        return None;
    }
    if !bytes.starts_with(b"%PDF") {
        return None;
    }

    if let Some(startxref_pos) = find_startxref(bytes) {
        if let Some(xref_offset) = parse_startxref_value(bytes, startxref_pos) {
            if let Some((xref_map, trailer)) = parse_traditional_xref(bytes, xref_offset) {
                let mut tree = PdfObjectTree {
                    objects: HashMap::new(),
                    trailer,
                };
                for ((_obj_num, _gen_num), offset) in &xref_map {
                    if let Some((key, obj)) = parse_object_at_offset(bytes, *offset) {
                        tree.objects.insert(key, obj);
                    }
                }
                resolve_object_streams(&mut tree, bytes);
                return Some(tree);
            }
        }
    }

    let mut tree = PdfObjectTree {
        objects: HashMap::new(),
        trailer: HashMap::new(),
    };
    scan_pdf_objects(bytes, &mut tree);
    if let Some(trailer) = scan_pdf_trailer(bytes) {
        tree.trailer = trailer;
    }
    resolve_object_streams(&mut tree, bytes);
    Some(tree)
}

fn resolve_pdf_ref(tree: &PdfObjectTree, obj: &PdfObject) -> Option<PdfObject> {
    match obj {
        PdfObject::IndirectRef { obj_num, gen_num } => {
            tree.objects.get(&(*obj_num, *gen_num)).cloned()
        }
        _ => Some(obj.clone()),
    }
}

fn object_to_string(obj: &PdfObject) -> String {
    match obj {
        PdfObject::Null => "null".to_string(),
        PdfObject::Bool(b) => b.to_string(),
        PdfObject::Number(n) => n.to_string(),
        PdfObject::String(s) => String::from_utf8_lossy(s).to_string(),
        PdfObject::Name(n) => format!("/{n}"),
        PdfObject::Array(a) => {
            let items: Vec<String> = a.iter().map(object_to_string).collect();
            format!("[{}]", items.join(" "))
        }
        PdfObject::Dictionary(d) => {
            let items: Vec<String> = d.iter()
                .map(|(k, v)| format!("/{} {}", k, object_to_string(v)))
                .collect();
            format!("<<{}>>", items.join(" "))
        }
        PdfObject::Stream { data, .. } => {
            let text = String::from_utf8_lossy(data);
            if text.is_empty() {
                "<stream>".to_string()
            } else {
                text.to_string()
            }
        }
        PdfObject::IndirectRef { obj_num, gen_num } => format!("{obj_num} {gen_num} R"),
    }
}

fn as_pdf_dict(obj: &PdfObject) -> Option<&HashMap<String, PdfObject>> {
    match obj {
        PdfObject::Dictionary(d) => Some(d),
        PdfObject::Stream { dict, .. } => Some(dict),
        _ => None,
    }
}

fn get_stream_data(obj: &PdfObject) -> Option<Vec<u8>> {
    match obj {
        PdfObject::Stream { dict, data } => {
            if let Some(PdfObject::Name(filter)) = dict.get("Filter") {
                if filter == "FlateDecode" {
                    return decompress_flate(data).ok();
                }
            }
            Some(data.clone())
        }
        _ => None,
    }
}

fn extract_javascript_from_object(tree: &PdfObjectTree, obj: &PdfObject) -> Option<String> {
    let obj = resolve_pdf_ref(tree, obj).unwrap_or_else(|| obj.clone());
    let dict = as_pdf_dict(&obj)?;
    if let Some(PdfObject::Name(ref s)) = dict.get("S") {
        if s == "JavaScript" {
            if let Some(js) = dict.get("JS") {
                let js_resolved = resolve_pdf_ref(tree, js).unwrap_or_else(|| js.clone());
                if let Some(data) = get_stream_data(&js_resolved) {
                    return Some(String::from_utf8_lossy(&data).to_string());
                }
                return Some(object_to_string(&js_resolved));
            }
        }
    }
    None
}

fn walk_embedded_files(tree: &PdfObjectTree, node: &HashMap<String, PdfObject>, files: &mut Vec<EmbeddedFile>) {
    if let Some(PdfObject::Array(names)) = node.get("Names") {
        for chunk in names.chunks(2) {
            if chunk.len() == 2 {
                let name = object_to_string(&chunk[0]);
                let file_spec = resolve_pdf_ref(tree, &chunk[1]).unwrap_or_else(|| chunk[1].clone());
                if let Some(spec_dict) = as_pdf_dict(&file_spec) {
                    if let Some(PdfObject::Dictionary(ref _ef_dict)) = spec_dict.get("EF") {
                        let mime = if let Some(PdfObject::Name(ref subtype)) = spec_dict.get("Subtype") {
                            subtype.clone()
                        } else {
                            String::new()
                        };
                        files.push(EmbeddedFile {
                            name,
                            mime_type: mime,
                            size: 0,
                            sha256: String::new(),
                            detected_real_type: None,
                        });
                    }
                }
            }
        }
    }
    if let Some(PdfObject::Array(kids)) = node.get("Kids") {
        for kid in kids {
            let kid_resolved = resolve_pdf_ref(tree, kid).unwrap_or_else(|| kid.clone());
            if let Some(kid_dict) = as_pdf_dict(&kid_resolved) {
                walk_embedded_files(tree, kid_dict, files);
            }
        }
    }
}
