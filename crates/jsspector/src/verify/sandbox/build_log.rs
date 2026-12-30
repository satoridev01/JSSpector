//! Where the time of an image build goes, read from what `docker build` prints about its steps. It goes into the
//! events of a verification: on a slow line nothing else says whether a build waited for packages, compiled an
//! addon for minutes or ran the project's own build.

use std::collections::{BTreeMap, BTreeSet};

/// The seconds of each kind of step, and what the package store said it had, fetched and gave.
pub(super) fn steps(log: &str) -> Vec<(&'static str, serde_json::Value)> {
    let mut kinds: BTreeMap<u32, &'static str> = BTreeMap::new();
    let mut took: BTreeMap<u32, f64> = BTreeMap::new();
    let mut ended: BTreeSet<u32> = BTreeSet::new();
    let mut store: BTreeMap<String, u64> = BTreeMap::new();
    for line in log.lines() {
        let Some((number, rest)) = line.strip_prefix('#').and_then(|line| line.split_once(' '))
        else {
            continue;
        };
        let Ok(number) = number.parse::<u32>() else {
            continue;
        };
        if let Some(seconds) = rest
            .strip_prefix("DONE ")
            .and_then(|text| text.strip_suffix('s'))
            && let Ok(seconds) = seconds.parse()
        {
            took.insert(number, seconds);
            ended.insert(number);
        } else if let Some((at, text)) = rest.split_once(' ')
            && let Ok(at) = at.parse::<f64>()
        {
            // A step that was broken off has no last word; it ran at least until it said this.
            if !ended.contains(&number) {
                took.insert(number, at);
            }
            if let Some(said) = text.strip_prefix("jss-store: ")
                && let Ok(serde_json::Value::Object(counts)) = serde_json::from_str(said)
            {
                // Several steps fetch, and each says what it got.
                for (name, count) in counts {
                    if let Some(count) = count.as_u64() {
                        *store.entry(name).or_default() += count;
                    }
                }
            }
        } else {
            kinds.entry(number).or_insert_with(|| kind(rest));
        }
    }
    let mut seconds: BTreeMap<&str, f64> = BTreeMap::new();
    for (number, time) in took {
        *seconds
            .entry(kinds.get(&number).copied().unwrap_or("other"))
            .or_default() += time;
    }
    let seconds: serde_json::Map<_, _> = seconds
        .into_iter()
        .filter(|(_, time)| *time >= 0.5)
        .map(|(kind, time)| {
            (
                kind.to_owned(),
                serde_json::json!((time * 10.0).round() / 10.0),
            )
        })
        .collect();
    let store = store.into_iter().map(|(name, count)| (name, count.into()));
    [("seconds", seconds), ("store", store.collect())]
        .into_iter()
        .filter(|(_, fields)| !fields.is_empty())
        .map(|(name, fields)| (name, serde_json::Value::Object(fields)))
        .collect()
}

/// What a step is for, by the line that starts it. The commands are ours (`runtime::dockerfile`), so a few words
/// of each tell them apart; nothing of the line itself is kept.
fn kind(line: &str) -> &'static str {
    const KINDS: [(&str, &str); 12] = [
        ("/jss-store.js fetch", "packages"),
        ("/jss-store.js lock", "lock-file"),
        ("/jss-store.js", "install"),
        ("npm ci", "install"),
        ("apt-get", "system"),
        ("apk add", "system"),
        (" install", "install"),
        ("base64 -d", "helpers"),
        ("COPY . /app", "sources"),
        ("load build context", "sources"),
        ("exporting", "export"),
        (" FROM ", "base-image"),
    ];
    // Beside the stock, a step is what its command is.
    let runs = line.contains("RUN ");
    let line = line
        .split_once("/jss-store.js with sh -c ")
        .map_or(line, |(_, command)| command);
    KINDS
        .iter()
        .find(|(words, _)| line.contains(words))
        .map_or_else(
            || {
                if runs { "commands" } else { "other" }
            },
            |(_, kind)| *kind,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_says_where_its_time_went() {
        let log = "#0 building with \"default\" instance using docker driver\n\
            #1 [internal] load build definition from Dockerfile\n#1 DONE 0.0s\n\
            #4 [jss-tools  1/25] FROM docker.io/library/node:22-slim\n#4 DONE 12.5s\n\
            #5 [jss-project 3/9] RUN mkdir -p /jss-lock; node /jss-store.js lock /jss-lock package-lock.json\n#5 CACHED\n\
            #6 [jss-packages 3/3] RUN --mount=type=cache node /jss-store.js fetch /spector-packages /jss-packages\n\
            #6 33.54 jss-store: {\"there\":722,\"fetched\":61,\"bytes\":5708909,\"left\":0}\n#6 DONE 33.7s\n\
            #7 [stage-3 2/5] RUN --mount=type=bind node /jss-store.js use /jss-packages; npm ci\n\
            #7 1.587 jss-store: {\"used\":783,\"missing\":2,\"name\":\"my-shop\"}\n\
            #7 220.6 npm error code ECONNRESET\n#7 ERROR: process \"npm ci\" did not complete\n";
        assert_eq!(
            serde_json::Value::Object(
                steps(log)
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value))
                    .collect()
            ),
            serde_json::json!({
                "seconds": {"base-image": 12.5, "packages": 33.7, "install": 220.6},
                "store": {"there": 722, "fetched": 61, "bytes": 5_708_909, "left": 0, "used": 783, "missing": 2},
            })
        );
        // Beside the stock.
        let log = "#4 [2/9] RUN --mount=type=ssh,id=jss-stock node /jss-store.js with sh -c 'apt-get update'\n#4 DONE 2.0s\n\
             #5 [3/9] RUN --mount=type=ssh,id=jss-stock node /jss-store.js with sh -c 'export JOBS=max; pnpm install'\n\
             #5 3.1 jss-store: {\"given\":61,\"bytes\":900,\"direct\":2}\n#5 DONE 3.5s\n\
             #6 [4/9] RUN --mount=type=ssh,id=jss-stock node /jss-store.js with sh -c 'pnpm run build'\n\
             #6 8.9 jss-store: {\"given\":4,\"bytes\":100,\"direct\":0}\n#6 DONE 9.0s\n";
        let [(_, seconds), (_, store)] = &steps(log)[..] else {
            panic!("{:?}", steps(log));
        };
        assert_eq!(
            seconds,
            &serde_json::json!({"system": 2.0, "install": 3.5, "commands": 9.0})
        );
        assert_eq!(
            store,
            &serde_json::json!({"given": 65, "bytes": 1000, "direct": 2})
        );
        // Nothing to tell of a build that came whole from the cache, or of other text.
        assert!(steps("#5 [2/3] RUN true\n#5 CACHED\nerror: # is no step\n#x 1\n").is_empty());
    }
}
