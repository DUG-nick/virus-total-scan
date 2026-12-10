### Texts of the window in English. Keep the ids in step with de.ftl.

-virustotal = VirusTotal

files = { $count ->
    [one] { $count } file
   *[other] { $count } files
}
close = Close
next = Next
back = Back
start = Start
cancel = Cancel
cancelling = Cancelling…

key-title = { -virustotal } API key
key-explain = vt-scan needs your personal { -virustotal } API key. It is stored in the credential store of your system.
key-link = Get your API key from { -virustotal }
key-label = API key
key-save = Save and continue
key-invalid = An API key consists of exactly 64 characters 0–9 and a–f.
key-store-error = The credential store is not available: { $error }

scope-title = Which files?
scope-selection = { $count ->
    [one] One item selected.
   *[other] { $count } items selected.
}
scope-recursive = Include subfolders
scope-hidden = Include hidden files
scope-symlinks = Follow symbolic links
scope-max-files = At most this many files
scope-max-size = Skip files larger than
scope-max-size-hint = 0 MB checks files of any size.

collecting = Listing files…

overview-title = Overview
overview-files = { $count ->
    [one] One file, { $size }.
   *[other] { $count } files, { $size } in total.
}
overview-estimate = { $minutes ->
    [one] The lookup takes about a minute.
   *[other] The lookup takes about { $minutes } minutes.
}
overview-quota = The free public API allows { $max } lookups per day. Not all files may be checked today.
skipped-files = { $count ->
    [one] One file is skipped.
   *[other] { $count } files are skipped.
}
truncated = Only the first { $max } files are checked.

checking-title = Checking files
uploading-title = Uploading files
progress = { $done } / { $total }
step-hashing = Computing the hash of { $name }
step-querying = Looking up { $name }
step-uploading = Uploading { $name }
step-analysing = Waiting for the analysis of { $name }
waiting = Waiting { $seconds } s for the request limit of the API.

choose-title = Upload unknown files?
choose-explain = { $count ->
    [one] { -virustotal } does not know one file. Choose whether to upload it.
   *[other] { -virustotal } does not know { $count } files. Choose which to upload.
}
upload-warning = Uploaded files and their names can be viewed and downloaded by { -virustotal } customers. Do not upload confidential or personal files.
select-all = Select all
select-none = Select none
upload = { $count ->
    [one] Upload one file
   *[other] Upload { $count } files
}
skip-upload = Do not upload

results-title = Results
only-flagged = Show only flagged files
column-status = Status
column-file = File
column-detections = Detections
column-report = Report
open-report = Open report
offer-upload = Upload unknown files…
change-key = Change API key
copy-csv = Copy as CSV
copy-json = Copy as JSON
too-large-hint = { $size } is more than { -virustotal } accepts.

status-malicious = malicious
status-suspicious = suspicious
status-error = error
status-unknown = unknown
status-pending = analysis pending
status-too-large = too large
status-not-checked = not checked
status-clean = clean

stopped-cancelled = The scan was cancelled.
stopped-unauthorized = { -virustotal } rejected the API key.
stopped-quota = The request quota of the API key is used up. Try again later.
stopped-error = The scan stopped: { $error }

## Context menu of the file manager
menu-hash = Check with { -virustotal } (hash)
menu-upload = Upload to { -virustotal }
