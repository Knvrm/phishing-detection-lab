# Interim dataset audit — IEEE SMS Phishing

## Files received
- `phishing_messages.csv`: 68,029 records after structural parsing.
- `phishing_campaigns.csv`: 35,128 campaigns.
- Extracted campaign URL records: 36,476; unique URL strings: 3,097.

## Important parsing correction
The raw `phishing_messages.csv` header has 6 fields, but every data row has 7 values. The rows contain an extra leading export index and an additional sender field that is not represented correctly in the header. The file was parsed positionally as:
`export_index, message_id, destination_number, message_text, sender, timestamp_unix, time_error_seconds`.

This mapping is inferred from consistent row structure and value formats; it should be checked against the dataset authors' schema before publication. The misleading original header was not carried into the cleaned file.

## Dataset limitations
- The repository describes these records as SMS messages collected from gateways and marked as phishing by VirusTotal and/or APWG. Therefore these are positive-class samples, not a balanced dataset.
- Do not calculate accuracy, specificity, or false-positive rate from these files alone.
- `phishing_messages.csv` and `phishing_campaigns.csv` do not join on the visible identifier fields: message IDs are 24-character hex strings, while campaign object IDs are a different set of 24-character hex strings; campaign rows and message rows should not be joined by row order.
- Every campaign has at least one URL in its URL list. There are 36,476 URL occurrences and 3,097 unique URL strings.
- Campaign message bodies use `#URL` placeholders. The extracted URL file retains the template and URL as separate fields; it does not fabricate a reconstructed original SMS.
- The messages file has 9,637 records with an empty sender value.
- Exact duplicate rows in the source files: 0 in each file as loaded for this audit.

## Intended use in benchmark_v1
- `ieee_messages_clean.csv`: phishing-positive text detection test.
- `ieee_campaign_urls.csv`: phishing-positive URL detection test.
- `ieee_campaigns_clean.csv`: campaign-level context and paired-message/template-to-URL stress test.
- These files are supplementary positive-only tests. A separate legitimate/negative control set is required to calculate FPR and balanced metrics.

## Source
Nahapetyan et al., "On SMS Phishing Tactics and Infrastructure", IEEE Symposium on Security and Privacy, 2024.
Repository README: https://github.com/wspr-ncsu/sms-phishing

- Extracted URLs from the actual SMS bodies: 14,574 occurrences, 2,030 unique URL strings.
- `ieee_message_urls.csv` links each extracted URL to its source SMS by `message_id`.
- `ieee_messages_clean.csv` now contains both `message_text` (original) and `message_text_without_urls` (URL-stripped variant) for separate text-only and message-context tests.
