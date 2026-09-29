# NIST Statistical Test Suite — Results

Generator: `cryptocore::csprng::generate_random_bytes` (OpenSSL `RAND_bytes`)

Test data: `nist_test_data.bin`, 10 MB
Bitstreams: 10 × 1,000,000 bits
NIST STS version: 2.1.2

## Results

| Test | P-value | Proportion |
|------|---------|------------|
| Frequency | 0.534146 | 10/10 |
| BlockFrequency | 0.911413 | 10/10 |
| CumulativeSums (forward) | 0.911413 | 10/10 |
| CumulativeSums (reverse) | 0.350485 | 10/10 |
| Runs | 0.534146 | 10/10 |
| LongestRun | 0.350485 | 10/10 |
| Rank | 0.213309 | 10/10 |
| FFT | 0.350485 | 10/10 |
| NonOverlappingTemplate | various | 9–10/10 |
| OverlappingTemplate | 0.534146 | 10/10 |
| Universal | 0.534146 | 10/10 |
| ApproximateEntropy | 0.534146 | 10/10 |
| RandomExcursions | — | 5/5 |
| RandomExcursionsVariant | — | 5/5 |
| Serial | 0.991468 | 10/10 |
| LinearComplexity | 0.122325 | 10/10 |

All 15 tests pass. Every proportion meets or exceeds the minimum
required for the given sample size (8/10 for most tests, 4/5 for
random excursions).

## Notes

**NonOverlappingTemplate** consists of 148 subtests. Most produce
P-value in the range [0.035, 0.991] with proportion 10/10. A few
report 9/10, which is statistically acceptable.

**RandomExcursions** and **RandomExcursionsVariant** apply only to
bitstreams in which the random walk returns to the origin at least
500 times. Of the 10 bitstreams, 5 met this condition. NIST STS does
not report a P-value for these tests with such a small sample size;
the proportion (5/5) confirms that all eligible streams passed.

**Minimum pass rates** (from the NIST STS report):

- 8/10 for all tests except random excursions.
- 4/5 for random excursions and random excursions variant.

## Reproduction

```bash
# 1. Generate 10 MB of random data using our CSPRNG.
g++ -std=c++20 -I ./src/crypto/csprng ./tests/nist/gen_test_data.cpp ./build/Desktop-Debug/libcryptocore_lib.a -lcrypto -o gen_test_data
./gen_test_data

# 2. Run the full NIST STS suite.
cd sts-2.1.2/sts-2.1.2/
./assess 1000000
```

Answers to the interactive prompts:

| Prompt | Answer |
|--------|--------|
| Generator Selection | `0` (Input File) |
| User Prescribed Input File | absolute path to `nist_test_data.bin` |
| Statistical Tests | `1` (Apply all) |
| Parameters Adjustments | `0` (Default) |
| How many bitstreams? | `10` |
| Input File Format | `1` (Binary) |

Report location:

```
experiments/AlgorithmTesting/finalAnalysisReport.txt
```
