
use super::{Result, error};
use remotefs_webdav::dav_xml_client::{
    AsyncDavClient, Auth, dav_xml::elements::Depth, headers::Overwrite,
};

pub struct ConditionalDav {
    root: reqwest::Url,
    http: reqwest::Client,
    dav: AsyncDavClient<reqwest::Client>,
    username: String,
    password: zeroize::Zeroizing<String>,
}

impl ConditionalDav {
    pub(super) fn new(root: &str, username: String, password: String) -> Result<Self> {
        let root = reqwest::Url::parse(root).map_err(error)?;
        if !matches!(root.scheme(), "http" | "https")
            || root.host_str().is_none()
            || !root.username().is_empty()
            || root.password().is_some()
            || root.query().is_some()
            || root.fragment().is_some()
        {
            return Err(error("invalid WebDAV base URL"));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(error)?;
        let dav = AsyncDavClient::reqwest_with(http.clone(), Auth::basic(&username, &password));
        Ok(Self {
            root,
            http,
            dav,
            username,
            password: zeroize::Zeroizing::new(password),
        })
    }

    fn resource(&self, path: &str, collection: bool) -> Result<String> {
        if !path.starts_with('/') || path.split('/').any(|p| matches!(p, "." | "..")) {
            return Err(error("invalid WebDAV path"));
        }
        let mut url = self.root.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| error("invalid WebDAV base URL"))?;
            segments.pop_if_empty();
            for component in path.split('/').filter(|p| !p.is_empty()) {
                segments.push(component);
            }
            if collection {
                segments.push("");
            }
        }
        Ok(url.to_string())
    }

    pub(super) async fn create_new(&self, path: &str, data: &[u8]) -> Result<()> {
        let url = self.resource(path, false)?;
        let response = self
            .http
            .put(url)
            .basic_auth(&self.username, Some(&*self.password))
            .header(reqwest::header::IF_NONE_MATCH, "*")
            .body(data.to_vec())
            .send()
            .await
            .map_err(error)?;
        if !response.status().is_success() {
            return Err(error(format!(
                "WebDAV create failed: HTTP {}",
                response.status()
            )));
        }
        Ok(())
    }

    pub(super) async fn move_or_copy(
        &self,
        source: &str,
        destination: &str,
        collection: bool,
        copy: bool,
    ) -> Result<()> {
        let source = self.resource(source, collection)?;
        let destination = self.resource(destination, collection)?;
        if copy {
            self.dav
                .copy(&source, &destination, Depth::Infinity, Overwrite::False)
                .await
                .map_err(error)
        } else {
            self.dav
                .mv(&source, &destination, Overwrite::False)
                .await
                .map_err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_paths_under_the_share_and_rejects_dot_segments() {
        let dav = ConditionalDav::new("http://localhost/dav/root/", String::new(), String::new())
            .unwrap();
        assert_eq!(
            dav.resource("/a b?#%.txt", false).unwrap(),
            "http://localhost/dav/root/a%20b%3F%23%25.txt"
        );
        assert!(dav.resource("/../outside", false).is_err());
        assert!(dav.resource("relative", false).is_err());
    }
}
