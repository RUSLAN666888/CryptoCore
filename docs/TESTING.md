# NIST Statistical Test Suite — Результаты

Генератор: `cryptocore::csprng::generate_random_bytes` (OpenSSL `RAND_bytes`)

Тестовые данные: `nist_test_data.bin`, 10 МБ
Потоки: 10 × 1 000 000 бит
Версия NIST STS: 2.1.2

## Результаты

| Тест | P-value | Доля прошедших |
|------|---------|----------------|
| Frequency | 0.534146 | 10/10 |
| BlockFrequency | 0.911413 | 10/10 |
| CumulativeSums (forward) | 0.911413 | 10/10 |
| CumulativeSums (reverse) | 0.350485 | 10/10 |
| Runs | 0.534146 | 10/10 |
| LongestRun | 0.350485 | 10/10 |
| Rank | 0.213309 | 10/10 |
| FFT | 0.350485 | 10/10 |
| NonOverlappingTemplate | различные | 9–10/10 |
| OverlappingTemplate | 0.534146 | 10/10 |
| Universal | 0.534146 | 10/10 |
| ApproximateEntropy | 0.534146 | 10/10 |
| RandomExcursions | — | 5/5 |
| RandomExcursionsVariant | — | 5/5 |
| Serial | 0.991468 | 10/10 |
| LinearComplexity | 0.122325 | 10/10 |

Все 15 тестов пройдены. Доля прошедших для каждого теста соответствует
или превышает минимальный порог для данного размера выборки
(8/10 для большинства тестов, 4/5 для random excursions).

## Примечания

**NonOverlappingTemplate** состоит из 148 подтестов. Большинство дают
P-value в диапазоне [0.035, 0.991] при доле 10/10. Несколько
показывают 9/10, что статистически допустимо.

**RandomExcursions** и **RandomExcursionsVariant** применяются только
к тем потокам, в которых случайное блуждание возвращается в ноль
как минимум 500 раз. Из 10 потоков этому условию удовлетворили 5.
NIST STS не вычисляет P-value для этих тестов при такой малой
выборке; доля (5/5) подтверждает, что все подходящие потоки прошли.

**Минимальные пороги прохождения** (из отчёта NIST STS):

- 8/10 для всех тестов, кроме random excursions.
- 4/5 для random excursions и random excursions variant.

## Воспроизведение

```bash
# 1. Сгенерировать 10 МБ случайных данных нашим CSPRNG.
g++ -std=c++20 -I ./src/crypto/csprng ./tests/nist/gen_test_data.cpp ./build/Desktop-Debug/libcryptocore_lib.a -lcrypto -o gen_test_data
./gen_test_data

# 2. Запустить полный набор NIST STS.
cd sts-2.1.2/sts-2.1.2/
./assess 1000000
