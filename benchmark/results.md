# VulnLens 基准评测结果

- 样本数：51
- TP / FP / FN：34 / 1 / 0
- Precision：0.9714　Recall：1.0000　F1：0.9855
- 完全正确文件数：50 / 51
- 行号命中率（±2 行）：1.0000

## 按漏洞类型

| 类型 | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| 不安全反序列化 | 2 | 1 | 0 | 0.667 | 1.000 | 0.800 |
| 不安全文件上传 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 硬编码凭据 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 开放重定向 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 路径遍历 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 操作系统命令注入 | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SQL 注入 | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 服务端请求伪造（SSRF） | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 服务端模板注入（SSTI） | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 弱加密算法 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 跨站脚本（XSS） | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| XML 外部实体注入（XXE） | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |

## 按语言

| 语言 | 样本 | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| java | 7 | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| javascript | 14 | 9 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| php | 9 | 7 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| python | 21 | 13 | 1 | 0 | 0.929 | 1.000 | 0.963 |

## 开发集 / 留出集

| 划分 | 样本 | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dev | 35 | 30 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| holdout | 6 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |

## 噪声集（安全对照）

| 样本 | 误报文件 | 干净文件 | 误报条数 |
| --- | --- | --- | --- |
| 10 | 1 | 9 | 1 |

## 逐文件结果

| 文件 | 标注 | 检出 | 行号（标注/检出） | 结果 |
| --- | --- | --- | --- | --- |
| py_sqli_fstring.py | sqli | sqli | 11 / 11 | 通过 |
| py_sqli_concat.py | sqli | sqli | 12 / 12 | 通过 |
| py_xss_return.py | xss | xss | 8 / 8 | 通过 |
| py_rce_system.py | rce | rce | 9 / 9 | 通过 |
| py_rce_subprocess.py | rce | rce | 10 / 9 | 通过 |
| py_path_traversal.py | path_traversal | path_traversal | 9 / 9 | 通过 |
| py_ssrf.py | ssrf | ssrf | 9 / 9 | 通过 |
| py_deserialization.py | deserialization | deserialization | 9 / 9 | 通过 |
| py_secret.py | hardcoded_secret | hardcoded_secret | 2 / 1 | 通过 |
| py_safe_flask.py | benign | - | 0 / - | 通过 |
| py_benign_cli.py | benign | - | 0 / - | 通过 |
| js_xss_innerhtml.js | xss | xss | 6 / 6 | 通过 |
| js_sqli_template.js | sqli | sqli | 7 / 7 | 通过 |
| js_rce_exec.js | rce | rce | 7 / 7 | 通过 |
| js_path_fs.js | path_traversal | path_traversal | 8 / 8 | 通过 |
| js_ssrf_fetch.js | ssrf | ssrf | 6 / 6 | 通过 |
| js_secret.js | hardcoded_secret | hardcoded_secret | 2 / 1 | 通过 |
| js_safe_express.js | benign | - | 0 / - | 通过 |
| php_sqli.php | sqli | sqli | 5 / 5 | 通过 |
| php_xss.php | xss | xss | 3 / 3 | 通过 |
| php_rce.php | rce | rce | 3 / 3 | 通过 |
| php_traversal.php | path_traversal | path_traversal | 3 / 3 | 通过 |
| php_unserialize.php | deserialization | deserialization | 3 / 3 | 通过 |
| php_safe.php | benign | - | 0 / - | 通过 |
| JavaSqli.java | sqli | sqli | 9 / 10 | 通过 |
| JavaRce.java | rce | rce | 6 / 5 | 通过 |
| JavaPath.java | path_traversal | path_traversal | 5 / 5 | 通过 |
| JavaXxe.java | xxe | xxe | 6 / 5 | 通过 |
| JavaSafe.java | benign | - | 0 / - | 通过 |
| holdout_py_sqli_percent.py | sqli | sqli | 9 / 10 | 通过 |
| holdout_js_xss_outer.js | xss | xss | 6 / 6 | 通过 |
| holdout_php_rce_post.php | rce | rce | 4 / 3 | 通过 |
| holdout_java_ssrf.java | ssrf | ssrf | 5 / 5 | 通过 |
| holdout_py_benign.py | benign | - | 0 / - | 通过 |
| holdout_js_benign.js | benign | - | 0 / - | 通过 |
| py_ssti.py | ssti | ssti | 8 / 8 | 通过 |
| py_open_redirect.py | open_redirect | open_redirect | 8 / 8 | 通过 |
| py_weak_crypto.py | weak_crypto | weak_crypto | 9 / 9 | 通过 |
| js_open_redirect.js | open_redirect | open_redirect | 6 / 6 | 通过 |
| js_weak_crypto.js | weak_crypto | weak_crypto | 2 / 2 | 通过 |
| php_file_upload.php | file_upload | file_upload | 3 / 3 | 通过 |
| noise_py_pickle_trusted.py | benign | deserialization | 0 / 5 | 误报 |
| noise_py_md5_checksum.py | benign | - | 0 / - | 通过 |
| noise_java_xml_safe.java | benign | - | 0 / - | 通过 |
| noise_js_innerhtml_static.js | benign | - | 0 / - | 通过 |
| noise_js_eval_const.js | benign | - | 0 / - | 通过 |
| noise_php_echo_static.php | benign | - | 0 / - | 通过 |
| noise_py_open_constant.py | benign | - | 0 / - | 通过 |
| noise_py_subprocess_list.py | benign | - | 0 / - | 通过 |
| noise_js_regex_exec.js | benign | - | 0 / - | 通过 |
| noise_py_env_secret.py | benign | - | 0 / - | 通过 |
