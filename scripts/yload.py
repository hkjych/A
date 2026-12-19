#!/usr/bin/env python3
"""快速 YAML 载入(只是「读」变快,语义不变)。

PyYAML 的 safe_load 是纯 Python 实现,19MB 的 T/clash.yaml 解析一次要 40 秒;
libyaml 的 CSafeLoader 只要 8 秒,而且和 SafeLoader 一样只构造标准类型
(dict/list/str/int/bool/None),不会构造任意对象。

用法:
    import yload
    doc = yload.load(open(path, encoding="utf-8"))    # 文件对象
    doc = yload.loads(text)                           # 字符串

环境里没有 libyaml(或个别畸形文件 C 解析器认不出)时自动退回纯 Python
SafeLoader,结果与旧行为完全一致,只是那一刻慢一点。
"""
import yaml

_FAST = getattr(yaml, "CSafeLoader", None)


def loads(text):
    if _FAST is not None:
        try:
            return yaml.load(text, Loader=_FAST)
        except yaml.YAMLError:
            pass                      # 退回纯 Python 解析器,报错信息与旧版一致
    return yaml.safe_load(text)


def load(fp):
    return loads(fp.read())
