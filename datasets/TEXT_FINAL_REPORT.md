# TEXT benchmark v1
Owner-reported successful run of finalize_text.py (7054a60).
Queue SHA256 fd31348176137d7787027435924c9e8d8de7dfd625e11774e90974a8eb321141.
Exact normalized PAIRED overlaps: 0. Remaining after cluster filtering: 1800 legitimate, 1796 phishing.
Validation: 500, 250 per class; SHA256 e22f02cf56f09564f9da256044a0961be102c873b6cc1060cd860b846e1f3239.
Test: 2000, 1000 per class; SHA256 7706cf942c80b7fc4b9671f16f6dab5d6d8505219a6627fa6c2beab1a857785e.
Files: datasets/splits/text/text_validation.csv and text_test.csv, local only.
Status: provisional source-derived labels, not manually verified. Character n-gram cosine threshold 0.85 is approximate; training near duplicates, source/class confounding, redaction, language, privacy and licensing remain. IMC text-only inputs are not necessarily originally URL-free. Do not tune on test.
