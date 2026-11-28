# ISCX-URL-2016 lexical feature files

- Id: `iscx_url_2016_features`
- Origin: https://www.unb.ca/cic/datasets/url-2016.html
- Kind: feature_only
- Composition: precomputed lexical features; no URL strings
- Licence: CIC terms
- Collection time: unknown
- Files: `safeshield_url_dataset_downloader/All.csv`, `safeshield_url_dataset_downloader/All_BestFirst.csv`, `safeshield_url_dataset_downloader/All_BestFirst_test (1).csv`, `safeshield_url_dataset_downloader/All_BestFirst_test (2).csv`, `safeshield_url_dataset_downloader/All_BestFirst_test.csv`, `safeshield_url_dataset_downloader/All_Infogain.csv`, `safeshield_url_dataset_downloader/All_Infogain_test.csv`, `safeshield_url_dataset_downloader/Defacement.csv`, `safeshield_url_dataset_downloader/Defacement_BestFirst.csv`, `safeshield_url_dataset_downloader/Defacement_Infogain (1).csv`, `safeshield_url_dataset_downloader/Defacement_Infogain.csv`, `safeshield_url_dataset_downloader/Defacement_Infogain_test.csv`, `safeshield_url_dataset_downloader/Malware.csv`, `safeshield_url_dataset_downloader/Malware_BestFirst.csv`, `safeshield_url_dataset_downloader/Malware_Infogain.csv`, `safeshield_url_dataset_downloader/Malware_Infogain_test.csv`, `safeshield_url_dataset_downloader/Phishing_BestFirst.csv`, `safeshield_url_dataset_downloader/Phishing_Infogain_test (1).csv`, `safeshield_url_dataset_downloader/Phishing_Infogain_test.csv`, `safeshield_url_dataset_downloader/Spam.csv`, `safeshield_url_dataset_downloader/Spam_BestFirst.csv`, `safeshield_url_dataset_downloader/Spam_BestFirst_test.csv`, `safeshield_url_dataset_downloader/Spam_Infogain.csv`, `safeshield_url_dataset_downloader/Spam_Infogain_test.csv`
- Notes: Can't train or test a URL-string model. Several files are duplicates.

## Measured

```json
{
  "files": [
    {
      "file": "All.csv",
      "rows": 36707,
      "columns": 80,
      "has_url_column": false,
      "class_counts": {
        "Defacement": 7930,
        "benign": 7781,
        "phishing": 7586,
        "malware": 6712,
        "spam": 6698
      },
      "duplicate_rows": 9754
    },
    {
      "file": "All_BestFirst.csv",
      "rows": 36694,
      "columns": 9,
      "has_url_column": false,
      "class_counts": {
        "Defacement": 7930,
        "benign": 7780,
        "phishing": 7575,
        "malware": 6711,
        "spam": 6698
      },
      "duplicate_rows": 25626
    },
    {
      "file": "All_BestFirst_test (1).csv",
      "rows": 36694,
      "columns": 9,
      "has_url_column": false,
      "class_counts": {
        "1": 7930,
        "0": 7780,
        "2": 7575,
        "3": 6711,
        "4": 6698
      },
      "duplicate_rows": 25626
    },
    {
      "file": "All_BestFirst_test (2).csv",
      "rows": 36694,
      "columns": 9,
      "has_url_column": false,
      "class_counts": {
        "1": 7930,
        "0": 7780,
        "2": 7575,
        "3": 6711,
        "4": 6698
      },
      "duplicate_rows": 25626
    },
    {
      "file": "All_BestFirst_test.csv",
      "rows": 36694,
      "columns": 9,
      "has_url_column": false,
      "class_counts": {
        "1": 7930,
        "0": 7780,
        "2": 7575,
        "3": 6711,
        "4": 6698
      },
      "duplicate_rows": 25626
    },
    {
      "file": "All_Infogain.csv",
      "rows": 36417,
      "columns": 13,
      "has_url_column": false,
      "class_counts": {
        "Defacement": 7930,
        "benign": 7776,
        "phishing": 7311,
        "malware": 6707,
        "spam": 6693
      },
      "duplicate_rows": 17124
    },
    {
      "file": "All_Infogain_test.csv",
      "rows": 36414,
      "columns": 13,
      "has_url_column": false,
      "class_counts": {
        "1": 7930,
        "0": 7773,
        "2": 7311,
        "3": 6707,
        "4": 6693
      },
      "duplicate_rows": 17124
    },
    {
      "file": "Defacement.csv",
      "rows": 15711,
      "columns": 80,
      "has_url_column": false,
      "class_counts": {
        "Defacement": 7930,
        "benign": 7781
      },
      "duplicate_rows": 3179
    },
    {
      "file": "Defacement_BestFirst.csv",
      "rows": 15711,
      "columns": 13,
      "has_url_column": false,
      "class_counts": {
        "Defacement": 7930,
        "benign": 7781
      },
      "duplicate_rows": 6275
    },
    {
      "file": "Defacement_Infogain (1).csv",
      "rows": 15711,
      "columns": 16,
      "has_url_column": false,
      "class_counts": {
        "Defacement": 7930,
        "benign": 7781
      },
      "duplicate_rows": 4842
    },
    {
      "file": "Defacement_Infogain.csv",
      "rows": 15711,
      "columns": 16,
      "has_url_column": false,
      "class_counts": {
        "Defacement": 7930,
        "benign": 7781
      },
      "duplicate_rows": 4842
    },
    {
      "file": "Defacement_Infogain_test.csv",
      "rows": 15711,
      "columns": 16,
      "has_url_column": false,
      "class_counts": {
        "1.00": 7930,
        "0": 7781
      },
      "duplicate_rows": 4842
    },
    {
      "file": "Malware.csv",
      "rows": 14493,
      "columns": 80,
      "has_url_column": false,
      "class_counts": {
        "benign": 7781,
        "malware": 6712
      },
      "duplicate_rows": 5298
    },
    {
      "file": "Malware_BestFirst.csv",
      "rows": 14487,
      "columns": 10,
      "has_url_column": false,
      "class_counts": {
        "benign": 7780,
        "malware": 6707
      },
      "duplicate_rows": 8772
    },
    {
      "file": "Malware_Infogain.csv",
      "rows": 14493,
      "columns": 8,
      "has_url_column": false,
      "class_counts": {
        "benign": 7781,
        "malware": 6712
      },
      "duplicate_rows": 9609
    },
    {
      "file": "Malware_Infogain_test.csv",
      "rows": 14493,
      "columns": 8,
      "has_url_column": false,
      "class_counts": {
        "0": 7781,
        "1": 6712
      },
      "duplicate_rows": 9609
    },
    {
      "file": "Phishing_BestFirst.csv",
      "rows": 15367,
      "columns": 14,
      "has_url_column": false,
      "class_counts": {
        "benign": 7781,
        "phishing": 7586
      },
      "duplicate_rows": 4206
    },
    {
      "file": "Phishing_Infogain_test (1).csv",
      "rows": 15367,
      "columns": 15,
      "has_url_column": false,
      "class_counts": {
        "0.00": 7781,
        "1.00": 7586
      },
      "duplicate_rows": 5076
    },
    {
      "file": "Phishing_Infogain_test.csv",
      "rows": 15367,
      "columns": 15,
      "has_url_column": false,
      "class_counts": {
        "0.00": 7781,
        "1.00": 7586
      },
      "duplicate_rows": 5076
    },
    {
      "file": "Spam.csv",
      "rows": 14479,
      "columns": 80,
      "has_url_column": false,
      "class_counts": {
        "benign": 7781,
        "spam": 6698
      },
      "duplicate_rows": 1684
    },
    {
      "file": "Spam_BestFirst.csv",
      "rows": 14479,
      "columns": 7,
      "has_url_column": false,
      "class_counts": {
        "benign": 7781,
        "spam": 6698
      },
      "duplicate_rows": 13926
    },
    {
      "file": "Spam_BestFirst_test.csv",
      "rows": 14479,
      "columns": 7,
      "has_url_column": false,
      "class_counts": {
        "1.00": 7781,
        "0.00": 6698
      },
      "duplicate_rows": 13926
    },
    {
      "file": "Spam_Infogain.csv",
      "rows": 14479,
      "columns": 6,
      "has_url_column": false,
      "class_counts": {
        "benign": 7781,
        "spam": 6698
      },
      "duplicate_rows": 14085
    },
    {
      "file": "Spam_Infogain_test.csv",
      "rows": 14479,
      "columns": 6,
      "has_url_column": false,
      "class_counts": {
        "0": 7781,
        "1": 6698
      },
      "duplicate_rows": 14082
    }
  ],
  "identical_file_groups": [
    [
      "All_BestFirst_test (1).csv",
      "All_BestFirst_test (2).csv",
      "All_BestFirst_test.csv"
    ],
    [
      "Defacement_Infogain (1).csv",
      "Defacement_Infogain.csv"
    ],
    [
      "Phishing_Infogain_test (1).csv",
      "Phishing_Infogain_test.csv"
    ]
  ]
}
```

