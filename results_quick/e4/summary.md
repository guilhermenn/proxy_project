| mode | label | n | median | p95 | p99 | delta_median | unit2_median | unit2_p95 | unit2_p99 | errors |
|---|---|---|---|---|---|---|---|---|---|---|
| direct | Acesso direto, sem proxy | 3000 | 0.463 | 0.551 | 0.629 |  | 0.310 | 0.430 | 0.540 | 0 |
| passthrough | Proxy sem classificação | 3000 | 0.945 | 1.159 | 1.363 | 0.000 | 0.930 | 1.170 | 1.350 | 0 |
| rf_proba | Proxy + RF (predict_proba) | 3000 | 6.882 | 9.453 | 10.660 | 5.937 | 5.870 | 8.610 | 10.260 | 0 |
| rf_fast | Proxy + RF (percurso direto) | 3000 | 1.304 | 1.586 | 1.779 | 0.359 | 1.560 | 2.640 | 2.990 | 0 |
| rf_fast_cache | Proxy + RF + cache LRU (10% distintos) | 3000 | 0.941 | 1.310 | 1.688 | -0.005 | 1.100 | 6.220 | 7.980 | 0 |
