# Evaluation on synthetic data

Written by `make evaluation`. **These numbers describe the generator, not a 5G network.** The attacks are drawn from the
same rules as the training data, so they say that the pipeline works and how the models compare, and nothing more.

- UEs are split, never windows. The test UEs are used once, after the model was chosen on the validation UEs.
- Intervals come from resampling whole UEs, because the windows of one UE are alike.
- The limits below were not tuned: the limit in use was fixed before, and the others only show the trade-off.

## Fleet with seed 7

283 UEs for training, 94 for validation, 94 for the test, 25 with an attack that is never trained on.

### Models

Macro F1 for each 5-second window of the test UEs, then F1 for each class.

| Model | Macro F1 | 95 % interval | normal | reg_flood | brute_force | impossible_travel | ping_pong | spoofing |
|---|---|---|---|---|---|---|---|---|
| XGBoost (in use) | 0.946 | 0.911 to 0.972 | 1.00 | 0.96 | 0.98 | 0.90 | 0.91 | 0.93 |
| Random Forest | 0.932 | 0.890 to 0.961 | 0.99 | 0.95 | 0.96 | 0.86 | 0.90 | 0.93 |
| Logistic regression | 0.872 | 0.805 to 0.902 | 0.99 | 0.88 | 0.87 | 0.75 | 0.86 | 0.88 |
| Hand-written rules | 0.758 | 0.692 to 0.805 | 0.99 | 0.80 | 0.98 | 0.37 | 0.76 | 0.65 |

### XGBoost, class by class

| Class | Precision | Recall | F1 | Average precision | Windows |
|---|---|---|---|---|---|
| normal | 0.998 | 0.995 | 0.996 | 1.000 | 27056 |
| reg_flood | 0.949 | 0.975 | 0.962 | 0.996 | 400 |
| brute_force | 0.969 | 0.994 | 0.981 | 0.999 | 469 |
| impossible_travel | 0.855 | 0.960 | 0.905 | 0.978 | 430 |
| ping_pong | 0.947 | 0.868 | 0.906 | 0.945 | 431 |
| spoofing | 0.882 | 0.981 | 0.929 | 0.990 | 367 |

### Confusion matrix

Rows are the truth, columns what XGBoost said.

|  | normal | reg_flood | brute_force | impossible_travel | ping_pong | spoofing |
|---|---|---|---|---|---|---|
| **normal** | 26909 | 20 | 15 | 64 | 21 | 27 |
| **reg_flood** | 10 | 390 | 0 | 0 | 0 | 0 |
| **brute_force** | 3 | 0 | 466 | 0 | 0 | 0 |
| **impossible_travel** | 17 | 0 | 0 | 413 | 0 | 0 |
| **ping_pong** | 30 | 0 | 0 | 6 | 374 | 21 |
| **spoofing** | 6 | 1 | 0 | 0 | 0 | 360 |

### What a false alarm costs

A UE that falls below the re-authentication limit has to authenticate again. A normal UE pays for that with nothing in return.

| Limit | Attacks flagged | Median time | Needless re-authentications for each normal UE and hour | Normal UEs hit in 30 minutes |
|---|---|---|---|---|
| 50 | 55 of 55 | 15 s | 0.61 | 7 of 86 |
| 60 | 55 of 55 | 10 s | 0.90 | 10 of 86 |
| 70 (in use) | 55 of 55 | 10 s | 1.23 | 15 of 86 |
| 80 | 55 of 55 | 5 s | 2.06 | 29 of 86 |
| 85 | 55 of 55 | 5 s | 2.53 | 37 of 86 |

6 of 86 normal UEs fell below 40 at least once, where the recommended action is to deny service.

## Fleet with seed 8

282 UEs for training, 94 for validation, 94 for the test, 25 with an attack that is never trained on.

### Models

Macro F1 for each 5-second window of the test UEs, then F1 for each class.

| Model | Macro F1 | 95 % interval | normal | reg_flood | brute_force | impossible_travel | ping_pong | spoofing |
|---|---|---|---|---|---|---|---|---|
| XGBoost (in use) | 0.961 | 0.943 to 0.973 | 1.00 | 0.96 | 0.98 | 0.94 | 0.92 | 0.97 |
| Random Forest | 0.948 | 0.921 to 0.964 | 1.00 | 0.95 | 0.98 | 0.89 | 0.90 | 0.97 |
| Logistic regression | 0.914 | 0.875 to 0.938 | 0.99 | 0.90 | 0.96 | 0.84 | 0.86 | 0.94 |
| Hand-written rules | 0.777 | 0.709 to 0.828 | 0.99 | 0.86 | 0.96 | 0.46 | 0.72 | 0.67 |

### XGBoost, class by class

| Class | Precision | Recall | F1 | Average precision | Windows |
|---|---|---|---|---|---|
| normal | 0.996 | 0.997 | 0.997 | 1.000 | 27474 |
| reg_flood | 0.941 | 0.974 | 0.957 | 0.991 | 455 |
| brute_force | 0.983 | 0.981 | 0.982 | 0.999 | 364 |
| impossible_travel | 0.959 | 0.920 | 0.939 | 0.973 | 427 |
| ping_pong | 0.951 | 0.887 | 0.918 | 0.971 | 477 |
| spoofing | 0.978 | 0.969 | 0.973 | 0.992 | 414 |

### Confusion matrix

Rows are the truth, columns what XGBoost said.

|  | normal | reg_flood | brute_force | impossible_travel | ping_pong | spoofing |
|---|---|---|---|---|---|---|
| **normal** | 27399 | 28 | 6 | 15 | 18 | 8 |
| **reg_flood** | 11 | 443 | 0 | 0 | 0 | 1 |
| **brute_force** | 7 | 0 | 357 | 0 | 0 | 0 |
| **impossible_travel** | 32 | 0 | 0 | 393 | 2 | 0 |
| **ping_pong** | 54 | 0 | 0 | 0 | 423 | 0 |
| **spoofing** | 9 | 0 | 0 | 2 | 2 | 401 |

### What a false alarm costs

A UE that falls below the re-authentication limit has to authenticate again. A normal UE pays for that with nothing in return.

| Limit | Attacks flagged | Median time | Needless re-authentications for each normal UE and hour | Normal UEs hit in 30 minutes |
|---|---|---|---|---|
| 50 | 55 of 55 | 15 s | 0.31 | 6 of 86 |
| 60 | 55 of 55 | 10 s | 0.82 | 10 of 86 |
| 70 (in use) | 55 of 55 | 10 s | 1.06 | 15 of 86 |
| 80 | 55 of 55 | 5 s | 1.88 | 23 of 86 |
| 85 | 55 of 55 | 5 s | 2.18 | 30 of 86 |

3 of 86 normal UEs fell below 40 at least once, where the recommended action is to deny service.
