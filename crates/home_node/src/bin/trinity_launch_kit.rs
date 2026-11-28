//! Creates an explicit, credential-free launcher for a removable share.

use reqwest::Url;
use std::{error::Error, fs, path::Path};

fn portal_link(input: &str) -> Result<String, Box<dyn Error>> {
    let url = Url::parse(input)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Supply the account portal's HTTPS URL without credentials, query parameters, or a fragment".into());
    }
    // URL serialization escapes quotes and angle brackets. Escape the HTML
    // ampersand for use in an attribute as well.
    Ok(url.as_str().replace('&', "&amp;"))
}

fn write_kit(portal: &str, destination: &Path) -> Result<(), Box<dyn Error>> {
    let link = portal_link(portal)?;
    fs::create_dir(destination)?;
    let content = format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Trinity Home Node</title></head>
<body><main>
<h1>Trinity Home Node</h1>
<p>Open the portal and sign in with your Atlantis account.</p>
<p><a href="{link}" rel="noreferrer">Connect to Home Node</a></p>
<p>The neighboring Shared folder is for files you choose to move between devices.</p>
</main></body>
</html>
"#
    );
    fs::write(destination.join("Open Home Node.html"), content)?;
    fs::create_dir(destination.join("Shared"))?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [portal, destination] = args.as_slice() else {
        return Err("Usage: trinity_launch_kit <https-account-portal> <new-output-folder>".into());
    };
    let portal = portal.to_str().ok_or("The portal URL must be UTF-8")?;
    write_kit(portal, Path::new(destination))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_the_launch_target_before_writing_a_share() {
        for input in [
            "http://trinity.example/",
            "https://user:secret@trinity.example/",
            "https://trinity.example/?session=secret",
            "https://trinity.example/#token",
            "file:///etc/passwd",
        ] {
            assert!(portal_link(input).is_err());
        }
        assert_eq!(
            portal_link("https://trinity.example/").unwrap(),
            "https://trinity.example/"
        );
    }
}
