---
title: PTA工具箱逆向-Cython与tracing
tags:
  - reverse
  - python
date: 2026-12-12 18:41:29
updated: 2026-12-13 21:12:10
excerpt: 离奇程度与撞大运程度堪比钟离假死.
---

前几段是半年前的成果,后几段是今天的成果,blog今日成.

这个PTA和计导用的PTA平台没有任何关系.

## 大引其入

> [【冰与火之舞丨Wav转谱】全球第一物量 Bad Apple 7328796物量](https://www.bilibili.com/video/BV1dUAmexEKW) 2025-02-23 17:55:43
> 
> 什么,原来早在我的[NanoSynth](https://github.com/redleaf1221/NanoSynth)之前,就有人做过纳米采音了?
> 
> 我必须立刻加群看看这是什么东西.
> 
> 靠,怎么要密钥?
> 
> 逆向?启动!

于是我们从[Leaked-翼龙](https://space.bilibili.com/616045770)的粉丝群`132292540`中获取到了两个包:

```
PTA工具箱-vSu1.0.7z          # onedir, 20MB Entry.exe + _internal/
└── Entry.exe
    _internal/
    ├── Demo.pyd  UI.pyd  Entry.pyd
    ├── Core/{AudioGenerator,LevelDataManager,Parser,Scripter}.pyd
    ├── Modules/{8个功能模块}.pyd
    ├── Tools/{KeyValidator,Logger,SettingsManager,Init_Settings}.pyd
    └── build/lib.win-amd64-cpython-312/     # <- Cython 的构建残留

PTA工具箱-v3.0.zip           # onefile, 135MB 单 exe
├── PTA工具箱-v3.0(UI).exe
└── hit.wav
```

运行一下,vSu1.0是在命令行中要求输入密钥,v3.0则是一个密钥验证窗口.

![v3.0的密钥验证](30_verify_window.png "old-fashion")

![vSu1.0的密钥验证](su10_verify_window.png "new-fashion")

那么显然它们都使用了`pyinstaller`和Cython,vSu1.0是onedir,而v3.0是onefile.

首先经典流程,pyinstxtractor耍起.

```powershell
python pyinstxtractor.py Entry.exe
```

vSu1.0的`Entry.pyc`只有这么点:

```python
from UI import main
if __name__ == "__main__":
    main()
```

v3.0 的`main.pyc`稍微长一点:

```python
import ttkbootstrap as tb, tkinter as tk, librosa, numpy as np, ...
from util import Validate

if __name__ == "__main__":
    root = tb.Window(themename='darkly')
    Validate(root)
    root.mainloop()
```

当然,这个Validate肯定不只是验证.

## 大绕其过

对于vSu1.0,我们可以直接同版本PyInstaller把一个`hack.py`编成onedir,放到目标旁边共用`_internal`.

```python
# hack.py
import code
code.interact(local=locals())
```

把`PYZ.pyz_extracted/`里的纯Python模块丢回去,环境就补完了,但是还是缺一些钩子,比如`TCL_LIBRARY`和`TK_LIBRARY`必须手动指到 `_internal/_tcl_data`和`_internal/_tk_data`.

这是因为我们的环境里没有`pyi_rth__tkinter`这个PyInstaller钩子,会导致`ttkbootstrap`爆炸,所以还要加上这样几行[^1]:

[^1]: 理论上装上`tkinter`然后import一下也能让PyInstaller自己生成这个钩子,没测.

```python
import os
internal_dir = os.path.abspath("_internal")
os.environ["TCL_LIBRARY"] = os.path.join(internal_dir, "_tcl_data")
os.environ["TK_LIBRARY"] = os.path.join(internal_dir, "_tk_data")
```

现在REPL就跑起来了,我们可以导入`Demo.pyd`.

![vSu1.0 import Demo+dir(Demo)](su10_dir_demo.png "自省能力,很奇妙吧")

一眼丁真,观察到`validate -> bool`和`qwerasdfzxcv`.`UI.Verify`里还有`verify -> bool`.由于一些奇妙注意力[^2],直接新建`boot_crack.py`进行Patch:

[^2]: 注意力:有些是Gemini 3.1 Pro的注意力.比如它一眼从一个全局读鉴定出要写`qwerasdfzxcv = True`.虽然解释是错的但是某种程度上是对的.

```python
# su1.0/boot_crack.py
import Demo, UI
Demo.Validate.validate = lambda *args, **kwargs: True
Demo.Validate.validate_key = lambda *args, **kwargs: True
Demo.qwerasdfzxcv = True
UI.Verify.verify = lambda *args, **kwargs: True
UI.main()
```

然后在REPL里`import boot_crack`.

![patch后的vSu1.0输入任意密钥均可启动](su10_bypass_done.png "我还没发力你就倒下了")

迁移到v3.0也很简单:

```python
import util
util.Validate.validate = lambda *args, **kwargs: True
# util.Validate.validate_key = lambda *args, **kwargs: True
util.qwerasdfzxcv = True
root = tb.Window(themename='darkly')
util.Validate(root)
root.mainloop()
root.quit()
root.destroy()
```

因为直接绕过了`main.pyc`,需要自己建窗口,调`Validate`.

当然由于Attention is All You Need,这里直接注意到了这些patch没有去操。!这个黑盒.

我们会在[大密其钥](#大密其钥)使用IDA白盒分析出这个密钥算法...吗?

1. 为什么`validate_key`不Patch?

- 实际上是试错试出来的,但原理也很好解释: v3.0的UI是`validate_key`建的,它就是`main`.

2. `qwerasdfzxcv`是什么? 

- 现在同样不清楚,但是它似乎对验证没有影响.猜测是"开发者模式"开关.

3. 为什么我花了这么多笔墨写`Validate`,`verify`呢?

- ...(静默)...

如果目标是破解和使用,那到此为止.

> 但那是废物的思维.

## 大追其踪

> 但是我还不知道功能算法是什么啊!

(以下trace来自v3.0)

### 双剑合璧

我懒得分析`.pyd`,于是类比VMProtect的分析方法,定位native方法的传入传出,侧面理解逻辑.

但是`sys.settrace`在这里不能用,或者说不能直接用.因为native方法没有帧,它调用的Python方法的帧的`f_back`则指向调用`.pyd`的那层Python帧.

但是Python终究是Python,我们可以monkey patch,也就是proxy包装调用,强行将native的方法调用提升到Python层.

通过结合proxy和`sys.settrace`,就实现了一个对`.pyd`内部同样有效的tracer,我称其为`proxy_tracer`[^3].

[^3]: 改造自[call-tracer](https://pypi.org/project/call-tracer/),Gemini 3.1 Pro与DeepSeek V4 Pro都有参与.

```python
# 简化示意
# 1. monkey patch:在.pyd的类/函数外面包一层,手工造call/return事件
@functools.wraps(func)
def func_proxy(*args, _func=func, _info=func_info, **kwargs):
    tracer._pause_recording = True # 别把自己也 trace 进去
    args_dict = _extract_args(_func, *args, **kwargs)
    tracer._manual_call(_func.__name__, _info['path'], _info['line'], args_dict)
    ret = _func(*args, **kwargs)
    tracer._manual_return(ret, ...)
    return ret

# 2. _manual_call 把"虚拟帧"压进线程本地栈
@classmethod
def _push_call(cls, caller_info, callee_info):
    cls.call_stack.stack.append((caller_info, callee_info))
```

然后`sys.settrace`负责记录传出Python调用,而`_get_effective_caller()`在发现`f_back`落在隐藏路径时,回退到`call_stack`栈顶:

```python
@staticmethod
def _get_effective_caller(frame):
    f = frame
    while f:
        if tracer._is_hidden(f.f_code.co_filename):
            return tracer.call_stack.stack[-1][1] # 用虚拟帧当调用者
        ...
```

于是日志里就会出现这样的行:

```
  457  0 CALL    (tkinter\__init__.py line 1968) CallWrapper.__call__ =>  (yourFiles\util.py line 1269) MusicToAdofai_Playable.make
  458  1 |   CALL (yourFiles\util.py line 1269) MusicToAdofai_Playable.make =>  (yourFiles\util.py line 1242) MusicToAdofai_Playable.get_points
  459  2 |   |   CALL (yourFiles\util.py line 1242) MusicToAdofai_Playable.get_points =>  (yourFiles\util.py line 1235) MusicToAdofai_Playable.get_peak_times
  465  3 |   |   |   CALL (yourFiles\util.py line 1235) MusicToAdofai_Playable.get_peak_times =>  (librosa\util\utils.py line 1234) peak_pick
```

`(yourFiles\util.py line 1235)`这个帧是合成出来的,`.pyd`里根本没有对应对象.

而且注意Cython编译时把行号和文件名都写进`co_filename`了,又是一个信息泄露.

插桩本身几乎不用改代码:

```python
import util
tracer.set_show_args(True)
tracer.set_realtime_print(True)
tracer.proxy_module(util) # 给util里所有类和函数套代理
tracer.set_path_whitelist(['yourFiles\\util'])
tracer.start()
util.MusicToAdofai_Playable.get_peak_times(None, "test.wav", 0.1)
tracer.end()
```

### f_locals的量子力学

当你想要读取`f_locals`进行一个路径,行号,类/函数名及局部变量的提取时:

```
numba\core\typing\old_builtins.py:294: RuntimeWarning: assigning None to unbound local 'op'
numba\core\typing\old_builtins.py:294: RuntimeWarning: assigning None to unbound local 'op2'
......
  File "numba\core\typing\old_builtins.py", line 294, in BitwiseShiftOperation
TypeError: '>' not supported between instances of 'Integer' and 'NoneType'
```

半年前Gemini 3.1 Pro将其归结为读取`f_locals`会将未初始化的局部变量设置为None.而今天,我(和溜溜梅)对其进行了从CPython 3.12.9底层出发的分析,见{% post_link Projects/f-locals与你-量子力学入门 %}.

## 大算其法

有trace就可以还原功能算法了.当然,Python内部的原生计算还是看不到,但函数调用一清二楚.

### MusicToAdofai_Playable

trace已经把参数全吐出来了:

```
CALL  =>  (librosa\core\audio.py line 56) load
        path = '...Hito wa Neko.wav', sr = 22050, mono = True, res_type = 'soxr_hq'
CALL  =>  (librosa\util\utils.py line 1234) peak_pick
        x = <3003568 samples float32>, pre_max = 1, post_max = 1,
        pre_avg = 1, post_avg = 1, delta = 0.1, wait = 5, sparse = True
RETURN <=
        retval = <30738 peaks int64> [21271, 21292, 21399, ...]
```

对着重写:

```python
y, sr = librosa.load(path, sr=22050, mono=True)
idx = librosa.util.peak_pick(y, pre_max=1, post_max=1, pre_avg=1,
                             post_avg=1, delta=0.1, wait=5)
```

然后有一个时间换算.浮点运算顺序会影响误差,于是LLM通过与原始`.pyd`的比较还原了时间换算写法: `idx / sr * 1000`.

这个算法没什么好说的,就是对音频的PCM波形用`librosa`的`peak_pick`寻峰.

### WavToHitSound

```
CALL    WavToHitSound.make =>  WavToHitSound.extract_dense_vibrations
input_file = 'Hito wa Neko.wav'
min_amplitude = 0.1
    CALL    WavToHitSound.extract_dense_vibrations =>  read
    file = 'Hito wa Neko.wav'
    RETURN  WavToHitSound.extract_dense_vibrations <=  read
    retval = (np.ndarray(shape=(6007135, 2), dtype=float64) [np.float64(0.0), np.float64(-1.19e-07), np.float64(0.0), np.float64(0.0), np.float64(0.0), ...], 44100)
    CALL    WavToHitSound.extract_dense_vibrations =>  _mean
    a = np.ndarray(shape=(6007135, 2), dtype=float64) [np.float64(0.0), np.float64(-1.19e-07), np.float64(0.0), np.float64(0.0), np.float64(0.0), ...]
    RETURN  WavToHitSound.extract_dense_vibrations <=  _mean
    retval = np.ndarray(shape=(6007135,), dtype=float64) [np.float64(-5.96e-08), np.float64(0.0), np.float64(0.0), np.float64(5.96e-08), np.float64(1.19e-07), ...]
    CALL    WavToHitSound.extract_dense_vibrations =>  where
    condition = np.ndarray(shape=(6007135,), dtype=bool) [np.False_, np.False_, np.False_, np.False_, np.False_, ...]
    RETURN  WavToHitSound.extract_dense_vibrations <=  where
    retval = (np.ndarray(shape=(6007135,), dtype=bool) [np.False_, np.False_, np.False_, np.False_, np.False_, ...], None, None)
RETURN  WavToHitSound.make <=  WavToHitSound.extract_dense_vibrations
retval = ((np.ndarray(shape=(2654404,), dtype=float64) [np.f..., 44100)
```

首先是`extract_dense_vibrations`,trace中看到`sf.read`->`mean(axis=1)`->`np.where(condition)`,这是取振幅足够大的采样点.

```python
def extract_dense_vibrations(self, input_file, min_amplitude=0.001):
    data, sample_rate = sf.read(input_file)
    if data.ndim > 1:
        data = data.mean(axis=1)
    vibration_indices = np.where(np.abs(data) > min_amplitude)[0]
    vibration_times = vibration_indices / sample_rate
    vibration_amplitudes = data[vibration_indices]
    return ((vibration_times, vibration_amplitudes), sample_rate)
```

然后是`generate_high_fidelity_audio`,途中会卡住很久没有任何trace,推断出里面有一个Python原生循环.

```python
def generate_high_fidelity_audio(cls, vibration_data, kick_sound_file: str, output_file: str, 
                                     output_sample_rate: int = 44100, normalize: bool = True, 
                                     volume_scale: float = 5.0) -> bool:
    vibration_indices, sr = vibration_data
    hit_data, hit_sr = sf.read(kick_sound_file, dtype='float64')
    if len(hit_data.shape) > 1 and hit_data.shape[1] > 1:
        hit_data = np.mean(hit_data, axis=1)
    hit_data = cls.resample_audio(hit_data, hit_sr, output_sample_rate)
    hit_len = len(hit_data)
    max_time, _ = vibration_indices[-1]
    total_len = max_time * sr + hit_len
    output_audio = np.zeros(total_len, dtype=np.float64)
    for idx in vibration_indices:
        end_idx = idx + hit_len
        if end_idx <= total_len:
            output_audio[idx:end_idx] += hit_data
    max_val = np.max(np.abs(output_audio))
    if normalize and max_val > 0:
        output_audio = (output_audio / max_val) * volume_scale
    sf.write(output_file, output_audio.astype(np.float32), output_sample_rate)
    return True
```

那么这是非常低效的.在冲激列上叠加单音等价于两者卷积.首先`numpy`有一个卷积,其次`scipy`有一个FFT加速卷积,如果你安装了`pytorch`还可以用GPU卷积,这几个没有使用FFT优化还可以手动使用FFT和iFFT在频域相乘来卷积.而你,我的朋友,你选择了使用一个Python原生循环,甚至没有JIT,对得起你的`numba`吗?

什么,`numba`是其它包的依赖,你可能没有手动安装它,那没事了.

最后,还有一个`apply_eq`,我们看到`butter`参数是:

```
butter(5, Wn=0.009070294784580499, btype='low')    # 200 / (44100/2)
butter(5, Wn=0.09070294784580499,  btype='high')   # 2000 / (44100/2)
```

所以是200Hz低通×1加上2000Hz高通×32,中间200Hz~2000Hz直接扔了.

这是一个相当暴力的对音频的操。!作,并且我认为已经背离了你做纳米采音的初衷了,我觉得是不是得故意保留一些食材的本味[^4]才知道你做的是纳米采音?

[^4]: 我的[NanoSynth](https://github.com/redleaf1221/NanoSynth)虽然由LLM生成,但没有任何EQ,欢迎品鉴喵.

## 大密其钥

> 但是我还不知道密钥算法是什么啊!

那么事实上,在半年前,我完全没有care这个密钥因为单点验证一Patch就掉.但是为了~~水字数~~,我决定蹬一蹬大肥鱼.

以下的目标都是v3.0.

### 漏水[^5]

[^5]: 指leak.

首先直接发现一个我在地下室而溜溜梅在第一层的事:

![可以读到验证函数的docstring](su10_docstring_persist.png "为什么不help()?下面告诉你")

Cython没有丢掉docstring,函数用途不用猜(虽然本来名字也很清晰).

解释两点:

1. 为什么要导入`pydoc`?

- 因为`pyinstaller`启动解释器带`-S`,这会跳过`site`模块.`help()`并不是内置函数,它是`site.sethelper()`模块注入到`builtins`的.

2. 为什么不直接`help(...)`?

- 因为`help(...)`会把临时结果写进文件再调用`more.com`,Windows的`more.com`会在一行内有超过5个非ASCII字符时丢弃这一行,很傻逼.

so,完整列表(怎么有一股梅味飘过来了):

| 方法 | docstring |
| --- | --- |
| `_get_sid()` | 获取系统SID(严格保持原有Windows实现) |
| `_get_ntp_time()` | 获取NTP时间(保持原始服务器列表) |
| `_split_main_part(part_main)` | 拆分主体部分(严格保持奇偶位拆分) |
| `_parse_components(light_key)` | 解析密钥组件(保持原始拆分顺序) |
| `_parse_expiry_date(part_number, valid_days)` | 解析有效期(完全保持原有日期格式) |
| `_verify_char_mapping(part_number, part_letter)` | 字符映射验证(保持原有字母-数字对应关系) |
| `_verify_number_sum(part_number, cc_part_number)` | 数字校验码验证(保持原始求和逻辑) |
| `_verify_checksum(light_key, cc_part_all)` | 校验和验证(完全保持原有计算方式) |
| `_verify_user(username)` | 用户验证(完全保持原有逻辑) |
| `_decrypt_key(black_key, offset)` | 密钥解密(完全保持原有逻辑) |
| `_core_validation(black_key)` | 核心验证流程(严格保持原始顺序) |

外加模块级全局:

```python
DEVELOPER_SID = ['S-1-5-21-3289986929-2348581710-1471315988-1003']
NTP_SERVERS   = ['time.windows.com', 'time.apple.com']
qwerasdfzxcv  = False
```

### 定位

`Demo.pyd`内部没有任何符号,如何定位这些密钥相关函数呢?

使用~~Aimlabs~~.

错误处理.这些函数都会调用:

```c
__Pyx_AddTraceback("util.Validate._decrypt_key", __pyx_clineno, __pyx_lineno,
                   "yourFiles\\\\util.py");
```

它的所在地是就是参数解析包装器(`PyArg_ParseTuple`的`takes exactly N positional argument`),最后调用的函数才是函数体.对每个方法重复一次,整张表都能重建出来.

### 分析

输入密钥,trace可得:

```
_core_validation
  -> _decrypt_key(offset=0..9)
  -> _verify_checksum(light_key, cc)
  -> _parse_components(light_key)
  -> _verify_user(username)
  -> 数字串,字母串 = _split_main_part(part_main)
  -> _verify_char_mapping(数字串, 字母串)
  -> _verify_number_sum(数字串, cc_part_number)
  -> _parse_expiry_date(数字串, yxq)
  -> now = _get_ntp_time(); now > expiry ?
```

首先经过的是`_decrypt_key(black_key, offset)`:

```python
def _decrypt_key(self, black_key, offset):
    light_key = "".join(chr(ord(c) - offset) for c in black_key).split("#")
    if len(light_key) >= 4:
        return "#".join(light_key[:-1]), int(light_key[-1])
    return None
```

`offset`由`_core_validation`从0试到9:

```python
for offset in range(10):
    r = self._decrypt_key(black_key, offset)
    if not r: continue
    ...
```

所以用户手里的密钥`black_key`都经过一个凯撒移位,`_parse_components`根据'#'分隔,可得解密后的`light_key`长这样:

```
<part_main> # <yxq> # <cc_part_number> # <username> # <cc>
```

随后是五重校验:

1. `_verify_checksum`: `sum(map(ord, light_key)) == cc`
2. `_verify_user`: `username == self._get_sid()`
-  `_split_main_part`: 把`part_main`按位置拆成两半,而且把奇数位倒序.也就是`main[::2]`和`main[1::2][::-1]`.
3. `_verify_char_mapping`: 校验上述得到的两组经过`a`–`j`代表`0`–`9`映射后相符.
4. `_verify_number_sum`: `sum(int(c) for c in 数字串) == cc_part_number`
- `_parse_expiry_date`:

```python
s = part_number[::2]
if len(s) != 8: return None
d = datetime.date(int(s[0:4]), int(s[4:6]), int(s[6:8]))
return d + datetime.timedelta(days=yxq) # yxq是有效期哦
```

所以日期只占数字串的偶数位,奇数位是填充[^6].

[^6]: 这点一度把LLM卡住让它以为`_parse_expiry_date`坏掉了,实际上就是这么设计的.

5. 通过NTP获取时间,然后校验.

轻松keygen it:

```python
TABLE = "abcdefghij"

def build(issue_date, days, sid, offset=0):
    x = "".join(issue_date[i // 2] if i % 2 == 0 else "0" for i in range(16))
    letters = "".join(TABLE[int(c)] for c in x)
    part_main = "".join(x[i] + letters[-1 - i] for i in range(16))
    light = f"{part_main}#{days}#{sum(int(c) for c in x)}#{sid}"
    key = light + "#" + str(sum(map(ord, light)))
    return "".join(chr(ord(c) + offset) for c in key) if offset else key
```

此外,还有一个作者通道: `if sid in DEVELOPER_SID: return True`.

### qwerasdfzxcv

那么,`qwerasdfzxcv`是什么呢?实际上,它就是已激活开关[^7].

[^7]: 这两张图是在vSu1.0上利用死代码复现的v3.0界面.

![qwerasdfzxcv=False时显示"还会拆包666"](su10_30_666.png "乐乐")

![qwerasdfzxcv=True时成功初始化](su10_30_success.png "不乐乐")

```
>>> util.qwerasdfzxcv = False
>>> util.Main(root);  harvest(root)
FLAG=False  root_title='PTA-冰与火工具箱-v3.0'  total_widgets=1
    TLabel: '还会拆包666'

>>> util.qwerasdfzxcv = True
FLAG=True   root_title='PTA-冰与火工具箱-v3.0'  total_widgets=35
    TLabel: 'PTA-冰与火工具箱(UI版)-v3.0 软件作者: Leaked翼龙 ...'
    TLabel: '关卡文件路径'   TButton: '浏览'   ...
```

申请查询作者年龄. -申请通过,见[大圈其钱](#大圈其钱).

`qwerasdfzxcv`的读取点在`Main.create_widgets`,写入点则是按钮回调:

```python
def validate_key(self):
    if self.validate(self.entry_key.get()):
        qwerasdfzxcv = True
        ... # 重建主界面
    else:
        messagebox.showerror("错误", "你这密钥不对哦")
```

## 大套其娃

上述流程在vSu1.0中也能走得通,直到你发现把对`Demo.Validate`的Patch去掉,程序照样不校验密钥.这说明vSu1.0的校验实际上发生于`UI.Verify.verify`中,而`Demo`在vSu1.0中完全是死代码.

你以为我要再痛苦地使用大量tricks分析`.pyd`了?错误的,我在第一层,溜溜梅在大气层,而作者在地下室.

### 大漏其水[^8]

[^8]: 指huge leak.

在补完环境后,溜溜梅注意到`_internal/Tools/KeyValidator.pyd`的旁边,还有一个`KeyValidator.pyc`,它有13.3KB.

![.pyd旁边有.pyc](su10_pycs.png "注意力涣散了")

也就是说:作者Cython编完没把`.py`从构建目录里清掉,`PyInstaller`又把同一份源码当成Python模块收进了PYZ.运行时`.pyd`靠扩展名后缀优先被import,PYZ那份字节码从不执行,但它把所有源码全都leak了.

`_internal`里能翻出20个不是依赖的`.pyc`: `UI`1个,加上`Core/`(5),`Modules/`(9),`Tools/`(5),除了`Demo`和`Entry`,应用自己的模块全在里面.

### 作者开智了?

但是在注意力发挥作用之前还是痛苦地看了看IDA,这下坏事了,这IDA里面没有各种常量,什么"DEVELOPER_SID"都搜不到.那么难道作者开智了,学会开藏了?

在`PyInit_Demo`调用的某个初始化函数中,可以看到这个:

```c
memcpy(stack, &unk_1800C0FD0, 0x11B8);
zlib = PyImport_ImportModule("zlib");
decompress = PyObject_GetAttr(zlib, "decompress");
mv = PyMemoryView_FromMemory(&unk_1800BB450, 16470, PyBUF_READ);
PyObject_CallFunctionObjArgs(decompress, mv, NULL);
```

以及提示:

> cannot initialise module strings. String compression was configured with the C macro 'CYTHON_COMPRESS_STRINGS=%d'.

这是Cython的字符串压缩选项.编译时把整张常量表zlib压成一个blob塞进`.rdata`,import时解压,再逐个`PyUnicode_InternFromString`.

`CYTHON_COMPRESS_STRINGS`是Cython 3.2.x引入的选项,在3.2.x之前,字符串压缩并不存在,默认明文.3.2.x,默认压缩方式是zlib,而3.3.x及以上则是LZSS[^9].

[^9]: [Cython Changelog](https://cython.readthedocs.io/en/latest/src/changes.html)

vSu1.0是zlib,v3.0是无压缩,这也说明了vSu1.0确实比v3.0晚,其实一直分析反了.

### 本来没想降维打击

很不幸的是,就在2026-12-12,完成这一部分时,[pylingual.io](https://pylingual.io)突发恶疾,523 Origin is unreachable.

于是直接本地部署[PyLingual](https://github.com/syssec-utd/pylingual),修复一个因为我不想用uv只想用conda和pip而代码里直接引用uvx的错误,即可反编译`.pyc`.

```
<module>                              Success  Equal
<module>.Tools.decrypt                Success  Equal
<module>.Tools.get_sid                Success  Equal
<module>.Tools.get_ntp_time           Success  Equal
<module>.Key.__init__                 Success  Equal
<module>.Verify.__init__              Success  Equal
<module>.Verify.get_state             Success  Equal
<module>.Verify.verify                Failure  Compilation Error
```

后面的没什么好说的了,除了`Verify.verify`因为CFG过于复杂把反编译器炸蒙了回退到CDG导致缩进爆炸,需要看看`.pyd`,其他的对溜溜梅来说轻而易举.

上表格:

| | v3.0(`util.Validate`) | vSu1.0(`Tools.KeyValidator`) |
| --- | --- | --- |
| 分隔符 | `#` | `#` |
| 加密原语 | 凯撒,`range(10)`枚举偏移 | 同一个凯撒,套两层枚举 |
| 校验码 | 单独一段,`sum(map(ord, light)) == cc` | 偏移自身,`sum % 10 == offset` |
| 日期藏法 | `part_number[::2]` | `numbers[::2]` |
| 绑定 | SID | SID或`'public'` |
| 产品标识 | 无 | `app_id == 'phiratoadofai'` |
| 时间源 | `time.windows.com`/`time.apple.com` | 额外`pool.ntp.org`/`ntp.tencent.com` |

keygen有些长,看我的[PTAReverse](https://github.com/redleaf1221/PTAReverse)仓库吧.

以及,经过一些手动修复和与PyLingual的搏斗后,vSu1.0的完整源码也能被干出来,还是见上述仓库.

### 撞大运

回头看半年前的成果,成功完全是一系列运气的叠加.

我首先分析的是vSu1.0,并通过盲目Patch所有返回bool的函数,以及一个不知有什么作用的属性,完全蒙过了校验.

那事实上起作用的只有`Verify`那一条,如果它不是单点校验,或者对`input()`有任何简单的校验,我的分析都会当场暴毙.

然后是"迁移"到v3.0.发现Patch`validate_key`会启动不起来?删掉.发现`Verify`根本不存在?删掉.然后又通过撞到单点校验的大运直接过了.

首先,这不是v3.0把vSu1.0的`Verify`删了,这是v3.0的代码在vSu1.0中是死代码,顺序是v3.0->vSu1.0.

其次,这两个版本的算法很大程度不同,实际上没有任何可以直接迁移的经验.这就是两次方向相反的瞎猜各自猜中了.

哎,暗黑心理学.哎,社交的手腕.哎,食人树.

## 大圈其钱

后面都是个人观点,如果你只打算看技术内容,那么可以关掉了.

### 食人树

来点OSINT:

> Leaked-翼龙
> 2026/10/3
> 我得感谢刚得的急性肠胃炎，让我明白了我现在遇到的问题
> 这几天，我一直被病痛折磨。烂在床上，游戏也不想打，视频也不想剪。我第一次觉得自己跟个废人一样
> 我本以为我能做到很多事情，我能做视频、我能直播、我能搞AI。但我在做这些事情的时候，我总感觉有锁链在架着我
> **直播**
> 说实话，老生常谈了。我总觉得我有比别人更多的精力和优势在这块，但结果总是不尽人意
> 我粉丝比别人多
> 我直播间画面布局比别人好看
> 但我的直播数据就是不如别人，甚至是比不过才几百、几千粉丝的主播
> 扯时间和积累？我说老生常谈，因为我直播六年整了，每年我都在吐槽，每年都tm一个样，直播间永远0人（气话，有时候还是有个别粉丝来看我的，我很感谢你们）
> **视频**
> 我知道，我已经很久没更新冰与火之舞的视频了，这是我的原因。我觉得我没有精力采音和做特效，尤其是做特效，累的。已经采完的、但还没做特效的，我有，没发
> 我一直在更卡丘的视频，因为我想在卡丘里面有点名气。但这个丝麻游戏搞得我一点做它的视频的心情没有，只是剪一些集锦
> 单纯靠b站收益吃饭肯定饿死自己，虽然我现在就只有这个吃。每次我想签约点什么，都要求18+。总感觉互联网在限制我
> 还有些其他吃的，比如xx创作激励。但我是音游区up，我觉得突然更一期其他游戏类型的视频是很诡异的，尽管我玩这些游戏。现在我面临着很尴尬的局面——更新的视频似乎只能是冰与火之舞
> 再说到这个冰。我已经脱离圈子几个月了，现在什么样我也不清楚，但我总感觉我像个被抛弃的老人，想追上又不知从何下手
> 我意识到一个潜意识，它认为粉丝数和视频质量是对等的。这在约束我必须做比以前更优质的谱面出来，但我做不到
> 再加上高三，我的时间被榨得越来越少，视频几乎不更，只能在空闲的时候直播一下，直播又没人看
> 我已经不知道我能干点什么了，也许，就算我肠胃炎好了，我大抵也只是一个废人吧
> 哎

为什么我推测作者是OI小子+LLM小子:

- 首先v3.0里有那个`(严格保持原有Windows实现)`,这不用说了,一股梅味.
- 那"原有Windows实现"是啥?那肯定是直接调用win32api,我猜测是C++类似物.
- 那为什么作者会C++呢?C++一般除了大学,就是中学的OI.那根据上述动态,很明显作者在高中.
- 并且看作者的措辞,比如这个"666",和算法选择都不像大学生,甚至没有一个非对称验签,那么作者基本90%是OI小子.

那这个PTA工具箱来自2025年,也就是他的高二.

我知道你想共情,啊\~作者好可怜你不许说他\~.

但是,如果你高三基本没时间,那你为什么还要接着播,然后在群里@全体 进行一个直播(这个管理是个机器人之类的,我不知道,我也不在乎):

![你订阅的UP「Leaked-翼龙-live」开播了！](qq_at_live.png "你在直播三小")

@全体 进行一个货币战争:

![全网第一 狸狸的早晨+狸职手续](qq_at_coin.png "你在货币三小")

@全体 进行一个晒卡:

*没找到图,反正是有的.*

还有TM @全体 进行一个中转站宣传??

![AI模型全半价](qq_at_relay.png "你在中转三小")

你TM犯法[^10]了知不知道,比如[帮信罪](https://zh.wikipedia.org/zh-hans/%E5%B8%AE%E5%8A%A9%E4%BF%A1%E6%81%AF%E7%BD%91%E7%BB%9C%E7%8A%AF%E7%BD%AA%E6%B4%BB%E5%8A%A8%E7%BD%AA),三年以下有期徒刑或者拘役,并处或者单处罚金.

[^10]: 个人观点,夸张修辞,不构成法律建议,不是审判,没有倡导网络暴力.图中只展示了国模,但是他的中转站是有GPT等的.

### 货币战争与梅

说回这个工具箱本身.它是一个赞助获取的模式,本质上就是付费售卖然后偶尔打个折.

但是它是梅做的.

比如[tasvideos](https://tasvideos.org/AIPolicy)在它的AI政策里写道:

> Due to the way LLMs are trained, plagiarism is effectively both inherent and inevitable in all AI-generated content. Should we knowingly host such material, we put ourselves at risk of legal repercussion.

尽管这个论断也是纯傻逼,因为它前面还允许梅发现的知识被使用,然后后面说这个内容有原罪.毒树之果懂吗?你要么承认LLM能造出新知识,要么你别用,因为用了就是抄袭人类的知识库.

但是顺着它的逻辑推演,我们也可以得到:我们应该开源LLM开发的项目,因为LLM的知识来自公共知识库,所以也应当将它生产的知识回馈给公共知识库.从公共知识中来,到公共知识中去.事实上,我也这么做了,我的所有LLM开发项目都是AGPL-3.0.希望你的也是.

那你用LLM制作东西,这个东西还用`librosa`,你的`MusicToAdofai_Playable`核心就是`peak_pick`,然后拿出去卖钱.虽然`librosa`是ISC License,并且我看公共知识库也没什么意见,但是不是太不厚道了呢?

### 大收其尾

本文章花费两天完成,重度LLM辅助.其中耗时最长的是`f_locals`量子力学的分析.

就这样吧,我已力竭.
