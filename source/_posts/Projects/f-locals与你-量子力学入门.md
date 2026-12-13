---
title: f_locals与你:量子力学入门
tags:
  - reverse
  - python
date: 2026-12-13 20:38:27
excerpt: 当你凝视f_locals时,f_locals也在凝视你.
---

## f_locals的量子力学

在{% post_link Projects/PTA工具箱逆向-Cython与tracing %}中,我提到了`proxy_tracer`初期的一个神秘bug.

当你想要读取`f_locals`进行一个路径,行号,类/函数名及局部变量的提取时:

```
numba\core\typing\old_builtins.py:294: RuntimeWarning: assigning None to unbound local 'op'
numba\core\typing\old_builtins.py:294: RuntimeWarning: assigning None to unbound local 'op2'
......
  File "numba\core\typing\old_builtins.py", line 294, in BitwiseShiftOperation
TypeError: '>' not supported between instances of 'Integer' and 'NoneType'
```

numba在导入阶段就暴毙了,发生了什么?半年前,写`proxy_tracer`的`Gemini 3.1 Pro`将其解释为:

> 直接读取frame.f_locals会触发CPython底层机制,将这些未初始化的变量强行赋值为None(并抛出你看到的RuntimeWarning: assigning None to unbound local 'ty'),这直接破坏了Numba内部依靠"未绑定变量"进行的类型推导和逻辑判断.

并引入了filter机制,强行过滤掉numba等模块,禁止读取它们的`f_locals`.

这个解释准确吗?并不.现在,让我们揭开神秘的面纱.

检查`old_builtins.py`的字节码:

```
code 'BitwiseShiftOperation' firstlineno=284
  names=('...', 'sorted', 'types', 'signed_domain', 'uint64', 'int64', 'signature', 'max', 'intp', 'cases', ...)
  varnames=('.0', 'op', 'op2', 'types', 'signature', 'max')

  L295  LOAD_NAME   sorted
  L295  LOAD_NAME   types ; LOAD_ATTR signed_domain
  L294  LOAD_FAST_AND_CLEAR  .0
  L294  LOAD_FAST_AND_CLEAR  op
  L294  LOAD_FAST_AND_CLEAR  op2
  L294  LOAD_FAST_AND_CLEAR  types
  L294  LOAD_FAST_AND_CLEAR  signature
  L294  LOAD_FAST_AND_CLEAR  max
  ...
  L295  FOR_ITER
  L296  STORE_FAST  op2
  L294  LOAD_GLOBAL NULL + signature
  L294  LOAD_GLOBAL NULL + max
  L294  ... CALL
  L294  STORE_NAME  cases
  L294  STORE_FAST  types / signature / max / op2 / op / .0   # 恢复
```

对应的源码:

```python
class BitwiseShiftOperation(ConcreteTemplate):
    cases = [signature(max(op, types.intp), op, op2)
             for op in sorted(types.signed_domain)
             for op2 in (types.uint64, types.int64)]
```

这是Python 3.12引入的[PEP 709 - 内联推导式](https://peps.python.org/pep-0709/),也就是对于一个列表推导式,不再新开一个函数帧,而是直接在原有的帧内运行.

op在这个帧的fast-locals槽位,进来先`LOAD_FAST_AND_CLEAR`把槽位清成NULL(未绑定),出去再`STORE_FAST`恢复.

看环境,这是在一个类体帧内,也就是

```
class C:
    y = 10
    z = [i for i in range(3)]
```

里后两行的运行环境.

执行`class C:`时,CPython大致做的是:

1. 调用\_\_build_class\_\_.

2. 创建一个临时命名空间ns={}.

3. 在这个ns里执行类体代码,类体帧的`frame->f_locals`就是ns.

4. 把ns交给元类创建类C.

所以op/op2一定不能泄露到`f_locals`中,否则会直接导致类创建出错.PEP 709需要保持原语义,于是CPython在`!_PyST_IsFunctionLike`的作用域内,也就是类体帧与模块帧内,为推导式变量打上`CO_FAST_HIDDEN`标志.

这个标志影响很多位置,总之op永远也不会出现在`frame->f_locals`中.

那么读取`frame.f_locals`与隐藏槽位又有什么关系呢?让我们来看`_PyFrame_GetLocals`的调用:

```c
/* frame.f_locals的getter, Python 里一句frame.f_locals走这里 */
PyObject *locals = _PyFrame_GetLocals(f->f_frame, 1); /* include_hidden = 1 */
if (locals) { f->f_fast_as_locals = 1; }
```

在CPython 3.12中,读取`frame.f_locals`时,返回的字典实际上是一个构造出的副本,特意设置了`include_hidden = 1`来包含隐藏槽位.这个只影响你看到什么,不影响bug.但它同时会设置`f_fast_as_locals`为1.

bug的核心:

```c
/* Python/sysmodule.c sys.settrace的call_trampoline*/
PyObject *result = _PyObject_FastCallTstate(..., callback, ...); // 调trace函数,我们在这里读取f_locals
PyFrame_LocalsToFast(frame, 1); // 回灌fast-local,clear = 1
```

```c
/* PyFrame_LocalsToFast */
if (f && f->f_fast_as_locals && _PyFrame_GetState(f) != FRAME_CLEARED) {
    _PyFrame_LocalsToFast(f->f_frame, clear);
    f->f_fast_as_locals = 0;
}
```

回调中读取`f_locals`,会导致`f_fast_as_locals`被设置为1,于是`PyFrame_LocalsToFast`生效,将`f_locals`回灌到fast-locals槽位.

```c
/* Objects/frameobject.c, _PyFrame_LocalsToFast */
PyObject *value = PyObject_GetItem(locals, name); // 隐藏槽位:永远 NULL
...
/* We only care about NULLs if clear is true. */ //clear=1,于是往下走
if (value == NULL) {
    PyErr_Clear();
    if (!clear) {
        continue;
    }
}
...
PyObject *oldvalue = fast[i]; // 槽位当前值
...
else if (value != oldvalue) {
    if (value == NULL) {
        // Probably can't delete this, since the compiler's flow
        // analysis may have already "proven" that it exists here:
        const char *e = "assigning None to unbound local %R";
        if (PyErr_WarnFormat(PyExc_RuntimeWarning, 0, e, name)) {
            // It's okay if frame_obj is NULL, just try anyways:
            PyErr_WriteUnraisable((PyObject *)frame->frame_obj);
        }
        value = Py_NewRef(Py_None);
    }
    Py_XSETREF(fast[i], Py_NewRef(value));
}
```

而op根本就不在`f_locals`中,这个调用还设置了`clear = 1`,于是,原本fast-locals槽位的值,不等于`f_locals`中的NULL,CPython抛出`RuntimeWarning`,将op设置为`None`,调用`max(op, types.intp)`时,op为`None`,于是KA-BOOM!

至于警告中提到的`unbound local 'op'`,实际上op只是在`f_locals`中不存在,它在fast-locals槽位中是有值的.

观测`f_locals`,竟然改变了fast-local的状态,这怎么不是量子力学呢?

知道了底层原理,那么一个更加优雅的方案是在`proxy_tracer`中检查`CO_OPTIMIZED`.类体帧和模块帧不带`CO_OPTIMIZED`标志,跳过它们就可以了.

更为巧合的是,这是一个3.12独属的bug.3.13修改了`call_trampoline`,移除了回灌.这是因为[PEP 667 - 命名空间的一致视图](https://peps.python.org/pep-0667/)[^1]将`f_locals`改为写穿代理,不再需要回灌.而3.11没有PEP 709,列表推导式跑在一个真正的函数帧里,不会出现`CO_FAST_HIDDEN`导致的这样的不一致.

[^1]: 这个PEP是[码农高天](https://space.bilibili.com/245645656)实现的,关注[码农高天](https://space.bilibili.com/245645656)谢谢喵.

本文的分析由LLM完成,我进行了一些理解和转述.我对Python了解并不多,如果你发现本文的分析有任何错误,欢迎火速拷打我.
