// A storage that answers what the fuzzer scripted and remembers what the
// proxy sent it. One request at a time, on a plain socket.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Default)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub announce_length: bool,
}

#[derive(Clone, Debug)]
pub struct Received {
    // lowercased request line and headers
    pub head: String,
    pub body: Vec<u8>,
    // false when the body stopped short of the length the proxy announced
    pub complete: bool,
}

#[derive(Default)]
struct State {
    answer: Answer,
    received: Option<Received>,
}

pub struct Upstream {
    pub port: u16,
    state: Arc<Mutex<State>>,
    busy: Arc<AtomicBool>,
}

impl Upstream {
    pub fn start() -> Upstream {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State::default()));
        let busy = Arc::new(AtomicBool::new(false));

        let (thread_state, thread_busy) = (state.clone(), busy.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                thread_busy.store(true, Ordering::SeqCst);
                serve(stream.unwrap(), &thread_state);
                thread_busy.store(false, Ordering::SeqCst);
            }
        });

        Upstream { port, state, busy }
    }

    pub fn script(&self, answer: Answer) {
        while self.busy.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }

        let mut state = self.state.lock().unwrap();
        state.answer = answer;
        state.received = None;
    }

    pub fn received(&self) -> Option<Received> {
        self.state.lock().unwrap().received.clone()
    }
}

fn serve(mut stream: TcpStream, state: &Mutex<State>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let mut buffer = Vec::new();
    let head_end = loop {
        if let Some(position) = find(&buffer, b"\r\n\r\n") {
            break position + 4;
        }
        if !read_more(&mut stream, &mut buffer) {
            return;
        }
    };

    let head = String::from_utf8_lossy(&buffer[..head_end]).to_ascii_lowercase();
    let mut body = buffer[head_end..].to_vec();
    let mut complete = true;

    if let Some(length) = header(&head, "content-length").and_then(|l| l.parse::<usize>().ok()) {
        while body.len() < length && complete {
            complete = read_more(&mut stream, &mut body);
        }
    } else if header(&head, "transfer-encoding").is_some() {
        let mut chunked = body;
        body = loop {
            if let Some(body) = dechunk(&chunked) {
                break body;
            }
            if !read_more(&mut stream, &mut chunked) {
                complete = false;
                break Vec::new();
            }
        };
    }

    let answer = {
        let mut state = state.lock().unwrap();
        state.received = Some(Received {
            head: head.clone(),
            body,
            complete,
        });
        state.answer.clone()
    };

    let _ = stream.write_all(&response(&answer, head.starts_with("head ")));
}

fn response(answer: &Answer, to_head: bool) -> Vec<u8> {
    let bodiless = to_head || matches!(answer.status, 204 | 304);

    let mut response = format!(
        "HTTP/1.1 {} Scripted\r\nconnection: close\r\n",
        answer.status
    );
    for (name, value) in &answer.headers {
        response.push_str(&format!("{}: {}\r\n", name, value));
    }
    if answer.announce_length && answer.status != 204 && answer.status != 304 {
        response.push_str(&format!("content-length: {}\r\n", answer.body.len()));
    } else if !bodiless {
        response.push_str("transfer-encoding: chunked\r\n");
    }
    response.push_str("\r\n");

    let mut response = response.into_bytes();
    if !bodiless {
        if answer.announce_length {
            response.extend_from_slice(&answer.body);
        } else {
            for chunk in answer.body.chunks(1000) {
                response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                response.extend_from_slice(chunk);
                response.extend_from_slice(b"\r\n");
            }
            response.extend_from_slice(b"0\r\n\r\n");
        }
    }

    response
}

fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> bool {
    let mut piece = [0; 65536];
    match stream.read(&mut piece) {
        Ok(read) if read > 0 => {
            buffer.extend_from_slice(&piece[..read]);
            true
        }
        _ => false,
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(header, _)| *header == name)
        .map(|(_, value)| value.trim())
}

// The body of a complete chunked message, None while chunks are missing.
fn dechunk(mut chunked: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();

    loop {
        let line_end = find(chunked, b"\r\n")?;
        let size = std::str::from_utf8(&chunked[..line_end]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        chunked = &chunked[line_end + 2..];

        if size == 0 {
            return Some(body);
        }
        if chunked.len() < size + 2 {
            return None;
        }
        body.extend_from_slice(&chunked[..size]);
        chunked = &chunked[size + 2..];
    }
}
