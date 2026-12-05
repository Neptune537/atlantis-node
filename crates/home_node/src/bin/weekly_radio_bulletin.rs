//! Fetch a dated, attributed bulletin and queue one spoken MP3 for Siren Radio.
use libc::{c_char, c_int, c_void};
use serde_json::{json, Value};
use std::{
    ffi::CString,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

const DEFAULT_ROOT: &str = "/home/zero/siren-radio/broadcast_engine/bulletins";
static SAMPLES: Mutex<Vec<i16>> = Mutex::new(Vec::new());

extern "C" fn audio_callback(samples: *mut i16, count: c_int, _events: *mut c_void) -> c_int {
    if !samples.is_null() && count > 0 {
        let slice = unsafe { std::slice::from_raw_parts(samples, count as usize) };
        if let Ok(mut output) = SAMPLES.lock() {
            output.extend_from_slice(slice);
        }
    }
    0
}

unsafe fn symbol<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
    let name = CString::new(name).map_err(|e| e.to_string())?;
    let ptr = unsafe { libc::dlsym(handle, name.as_ptr()) };
    if ptr.is_null() {
        return Err(format!("missing speech symbol {}", name.to_string_lossy()));
    }
    Ok(unsafe { std::mem::transmute_copy(&ptr) })
}

fn speak_to_mp3(script: &str, output: &std::path::Path) -> Result<(), String> {
    unsafe {
        let library = CString::new("libespeak-ng.so.1").unwrap();
        let handle = libc::dlopen(library.as_ptr(), libc::RTLD_NOW);
        if handle.is_null() {
            return Err("libespeak-ng.so.1 unavailable".into());
        }
        type Init = unsafe extern "C" fn(c_int, c_int, *const c_char, c_int) -> c_int;
        type SetCallback =
            unsafe extern "C" fn(Option<extern "C" fn(*mut i16, c_int, *mut c_void) -> c_int>);
        type Synth = unsafe extern "C" fn(
            *const c_void,
            usize,
            u32,
            c_int,
            u32,
            u32,
            *mut u32,
            *mut c_void,
        ) -> c_int;
        type Sync = unsafe extern "C" fn() -> c_int;
        type Terminate = unsafe extern "C" fn() -> c_int;
        let init: Init = symbol(handle, "espeak_Initialize")?;
        let set_callback: SetCallback = symbol(handle, "espeak_SetSynthCallback")?;
        let synth: Synth = symbol(handle, "espeak_Synth")?;
        let sync: Sync = symbol(handle, "espeak_Synchronize")?;
        let terminate: Terminate = symbol(handle, "espeak_Terminate")?;
        let sample_rate = init(1, 0, std::ptr::null(), 0);
        if sample_rate <= 0 {
            return Err("speech initialization failed".into());
        }
        set_callback(Some(audio_callback));
        SAMPLES.lock().map_err(|e| e.to_string())?.clear();
        let text = CString::new(script).map_err(|e| e.to_string())?;
        if synth(
            text.as_ptr().cast(),
            text.as_bytes_with_nul().len(),
            0,
            1,
            0,
            1,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) != 0
            || sync() != 0
        {
            return Err("speech synthesis failed".into());
        }
        let audio = SAMPLES.lock().map_err(|e| e.to_string())?;
        if audio.is_empty() {
            return Err("speech engine produced no audio".into());
        }
        let mut child = Command::new("/home/zero/.local/bin/ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-y",
                "-f",
                "s16le",
                "-ar",
                &sample_rate.to_string(),
                "-ac",
                "1",
                "-i",
                "pipe:0",
                "-codec:a",
                "libmp3lame",
                "-b:a",
                "128k",
            ])
            .arg(output)
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let pcm: Vec<u8> = audio.iter().flat_map(|s| s.to_le_bytes()).collect();
        child
            .stdin
            .take()
            .ok_or("ffmpeg stdin unavailable")?
            .write_all(&pcm)
            .map_err(|e| e.to_string())?;
        if !child.wait().map_err(|e| e.to_string())?.success() {
            return Err("ffmpeg encoding failed".into());
        }
        terminate();
        libc::dlclose(handle);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_spoken_mp3() {
        let path =
            std::env::temp_dir().join(format!("siren-speech-test-{}.mp3", std::process::id()));
        speak_to_mp3("Siren Radio news update.", &path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > 1000, "spoken MP3 was empty");
        speak_to_mp3("Second news update.", &path).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 1000);
        std::fs::remove_file(path).unwrap();
    }
}

fn tag(item: &str, name: &str) -> Option<String> {
    let start = item.find(&format!("<{name}>"))? + name.len() + 2;
    let end = item[start..].find(&format!("</{name}>"))? + start;
    let raw = item[start..end]
        .trim()
        .trim_start_matches("<![CDATA[")
        .trim_end_matches("]]>");
    Some(
        raw.replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">"),
    )
}

fn feed_items(xml: &str, source: &str) -> Vec<Value> {
    xml.split("<item>").skip(1).filter_map(|chunk| {
        let item = chunk.split("</item>").next()?;
        Some(json!({"title": tag(item,"title")?, "url":tag(item,"link")?, "published":tag(item,"pubDate"), "source":source}))
    }).take(5).collect()
}

async fn fetch_text(client: &reqwest::Client, url: &str) -> Result<String, String> {
    client
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::builder()
        .user_agent("SirenRadioWeekly/1.0 (weather and news bulletin; contact: admin@tr7n7t7.com)")
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let cities = [
        ("Houston", "29.7604,-95.3698"),
        ("New York City", "40.7128,-74.0060"),
        ("Orlando", "28.5383,-81.3792"),
        ("Los Angeles", "34.0522,-118.2437"),
    ];
    let mut weather = Vec::new();
    let mut spoken = vec!["This is the weekly Siren Radio news and weather update.".to_string()];
    for (city, point) in cities {
        let point_url = format!("https://api.weather.gov/points/{point}");
        match fetch_text(&client, &point_url)
            .await
            .and_then(|body| serde_json::from_str::<Value>(&body).map_err(|e| e.to_string()))
        {
            Ok(point_data) => {
                if let Some(forecast_url) = point_data
                    .pointer("/properties/forecast")
                    .and_then(Value::as_str)
                {
                    match fetch_text(&client, forecast_url).await.and_then(|body| {
                        serde_json::from_str::<Value>(&body).map_err(|e| e.to_string())
                    }) {
                        Ok(data) => {
                            let periods = data
                                .pointer("/properties/periods")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            let periods: Vec<Value> = periods.into_iter().take(2).map(|p| json!({"name":p["name"],"temperature":p["temperature"],"temperatureUnit":p["temperatureUnit"],"shortForecast":p["shortForecast"],"startTime":p["startTime"]})).collect();
                            if let Some(p) = periods.first() {
                                spoken.push(format!(
                                    "{} weather: {}, {} degrees {}.",
                                    city,
                                    p["shortForecast"]
                                        .as_str()
                                        .unwrap_or("forecast unavailable"),
                                    p["temperature"].as_i64().unwrap_or(0),
                                    p["temperatureUnit"].as_str().unwrap_or("F")
                                ));
                            }
                            weather.push(json!({"city":city,"source":"National Weather Service","url":forecast_url,"periods":periods}));
                        }
                        Err(e) => {
                            eprintln!("{city} forecast: {e}");
                            weather.push(json!({"city":city,"error":e}));
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("{city} point: {e}");
                weather.push(json!({"city":city,"error":e}));
            }
        }
    }
    let feeds = [
        (
            "World",
            "BBC News",
            "https://feeds.bbci.co.uk/news/world/rss.xml",
        ),
        (
            "U.S. government and politics",
            "PBS News",
            "https://www.pbs.org/newshour/feeds/rss/politics",
        ),
        (
            "U.S. headlines",
            "PBS News",
            "https://www.pbs.org/newshour/feeds/rss/headlines",
        ),
    ];
    let mut news = Vec::new();
    let mut short_scripts = Vec::new();
    for (section, source, url) in feeds {
        match fetch_text(&client, url).await {
            Ok(xml) => {
                let items = feed_items(&xml, source);
                if !items.is_empty() {
                    spoken.push(format!("{} news, from {}.", section, source));
                    if let Some(title) = items[0]["title"].as_str() {
                        short_scripts.push(format!(
                            "Siren Radio {} update. {}, according to {}.",
                            section, title, source
                        ));
                    }
                    for item in items.iter().take(3) {
                        if let Some(title) = item["title"].as_str() {
                            spoken.push(title.to_string());
                        }
                    }
                }
                news.push(json!({"section":section,"source":source,"feed_url":url,"items":items}));
            }
            Err(e) => {
                eprintln!("{section} feed: {e}");
                news.push(json!({"section":section,"source":source,"feed_url":url,"error":e}));
            }
        }
    }
    if spoken.len() < 5 {
        return Err("too few live sources for a bulletin".into());
    }
    let generated_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let output = json!({"generated_unix":generated_unix,"weather":weather,"news":news,"script":spoken.join(" ")});
    let root = std::env::var_os("SIREN_BULLETIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ROOT));
    std::fs::create_dir_all(&root)?;
    let temp_mp3 = root.join("weekly_bulletin.tmp.mp3");
    speak_to_mp3(output["script"].as_str().unwrap_or(""), &temp_mp3)?;
    for (index, script) in short_scripts.iter().enumerate() {
        speak_to_mp3(script, &root.join(format!("short_news_{index}.tmp.mp3")))?;
    }
    std::fs::write(
        root.join("latest_weekly_bulletin.json.tmp"),
        serde_json::to_vec_pretty(&output)?,
    )?;
    std::fs::rename(
        root.join("latest_weekly_bulletin.json.tmp"),
        root.join("latest_weekly_bulletin.json"),
    )?;
    std::fs::rename(temp_mp3, root.join("weekly_bulletin.mp3"))?;
    for index in 0..3 {
        let final_path = root.join(format!("short_news_{index}.mp3"));
        let temp_path = root.join(format!("short_news_{index}.tmp.mp3"));
        if temp_path.exists() {
            std::fs::rename(temp_path, final_path)?;
        } else if final_path.exists() {
            std::fs::remove_file(final_path)?;
        }
    }
    println!("queued weekly bulletin at {generated_unix}");
    Ok(())
}
