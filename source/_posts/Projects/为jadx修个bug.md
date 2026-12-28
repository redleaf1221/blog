---
title: 为jadx修个bug
tags:
  - reverse
date: 2026-12-26 11:27:38
excerpt: 也许jadx并不适合重度混淆的jar...
---

## 表现

![这个函数应该返回byte\[\]却解析为了返回boolean](inherit_bug.png "并不是很符合逻辑...")

`isValidActivationCode`怎么能用来转换字符串到`byte[]`呢?

这很诡异,不是吗?

## 分析

首先让我们回到没有做任何mapping的原始jar里.

观察这个方法的bytecode:

```
const-string    v0, v0
invoke-static   v0 <= {v0}, Ls/Evk;->_(Ljava/lang/String;)[B
return          v0
```

它实际调用的确实是一个返回`byte[]`的方法`Ls/Evk;->_(Ljava/lang/String;)[B`.

而`isValidActivationCode`对应`s.Evk`类的`Ls/Evk;->_(Ljava/lang/String;)Z`方法,两者区别只在返回值类型上.

![上述方法的截图](sMocIsValidActivationCode.png "受害者")

查找继承图,

```
s.pVy->s.bXV->s.DJS->s.Lbb->s.OZu->s.Evk
```

注意到`s.Evk`一路自`s.pVY`继承,这个类定义了`Ls/pVY;->_(Ljava/lang/String;)[B`.


![上述方法的截图](spVYtoLatinBytes.png "加害者")

签名与调用处完全一致,这就是实际调用的方法了,为什么jadx会错误地解析呢?

## 深度思考

clone jadx源码,定位到:

![resolveMethod向父类查找时使用mth.makeSignature(false)](target.png "找到你了")

在`jadx-core/src/main/java/jadx/core/dex/nodes/RootNode.java`的`resolveMethod`中:

首先,`mth.getDeclClass()`获取的是这个调用中方法*看起来*所属的类.这里,它是`s.Evk`.

`cls.searchMethod(mth);`,这是在一个每个类建立的hashMap中直接寻找.

hashMap在该类加载完方法和字段之后由`buildCache()`一次性建立.它只存储属于自身类的方法,不包含继承的方法.

因为继承出来的方法终究是较少的,这个cache能加速方法查找.cache使用`name(参数描述符)返回类型描述符`的完整签名,这里不会命中它.

于是走到`deepResolveMethod(cls, mth.makeSignature(false));`,这里就是问题所在.

`mth.makeSignature(false)`为方法生成一个不包含类名的签名,同时,`includeRetType=false`剥离了返回类型信息.

原本是`Ls/Evk;->_(Ljava/lang/String;)[B`的引用就这样变成了`_(Ljava/lang/String;)`.

```java
@Nullable
private MethodNode deepResolveMethod(@NotNull ClassNode cls, String signature) {
  for (MethodNode m : cls.getMethods()) {
    if (m.getMethodInfo().getShortId().startsWith(signature)) {
      return m;
    }
  }
  MethodNode found;
  ArgType superClass = cls.getSuperClass();
  if (superClass != null) {
    ClassNode superNode = resolveClass(superClass);
    if (superNode != null) {
      found = deepResolveMethod(superNode, signature);
      if (found != null) {
        return found;
      }
    }
  }
  for (ArgType iFaceType : cls.getInterfaces()) {
    ClassNode iFaceNode = resolveClass(iFaceType);
    if (iFaceNode != null) {
      found = deepResolveMethod(iFaceNode, signature);
      if (found != null) {
        return found;
      }
    }
  }
  return null;
}
```

进入`deepResolveMethod`,这个方法是一个简单的按照父类和接口的递归,并且使用`startsWith`来判断是否找到.

于是从`s.Evk`开始搜索,`_(Ljava/lang/String;)Z`正好startsWith`_(Ljava/lang/String;)`,于是调用便被错误地安到了它头上.

## 解决

正是`mth.makeSignature(false)`剥离了返回类型导致的问题.

解决方案也很简单,只需要把`includeRetType`改为`true`,让生成的`signature`包含返回类型信息即可.

```java
// include return type: method descriptor distinguishes same name+args with different return types
return deepResolveMethod(cls, mth.makeSignature(true));
```

![正确解析](done.png "ez")
