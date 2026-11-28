---
title: 野生的reverse题目与Inno Setup逆向
tags:
  - reverse
date: 2026-11-28 12:18:58
excerpt: 学习版资源当然要用来学习!
---

## 你成功引起了我的注意

正在笔者愉快地网上冲浪并如巨龙一般收集藏品时,一则这样的发布[^1]直接让我眩晕瘫坐:

[^1]: 很遗憾因为这是学习版资源并且Kanru Hua is watching you,我必须gatekeep一下.

![Aosumi CTF Challenge #2](intro.png "?!67!?")

```
Aosumi CTF Challenge #2
Download 1.6.0tp67: ...
If you can install this, you will see a flag.txt containing AosumiCTF{XXXXX-XXXXX-XXXXX-XXXXX-XXXXX}, the five-segment code is the redemption code to access to source code of 1.6.0tp1. Use it in ...
Eventually I will release the src anyways, maybe a few days later.

How many corners has fog?
Every answer has to be right. The questions are absurd. The installer’s logic is precise. Find out how it decides what counts as an answer.
Category: pwn 
```

## 拿着手机找手机

下载,查壳,`Exeinfo PE`告诉我们这是一个由`Inno Setup`打包的安装包,以及`try InnoExtractor`之类的.

![Exeinfo PE的输出](exeinfope.png "打得过DIE")

秉持着CTF作者不应该对我进行锁机,勒索,格盘之类操作的理念,打开这个安装包:

![安装包有1000个问题需要回答](questions.png "这是人话吗")

根据题面,显然我们需要对这个安装包进行逆向,来获取这1000个问题的答案.

在继续网上冲浪后,我们能从神秘的东方网站找到连神秘的北方网站~~rut****er~~都下载不到的,带着神秘`version.dll`的`InnoExtractor 2027 Ultra`[^2].

[^2]: 其实有开源工具,不过我用的是这个学习版.

直接把安装包拖进去,我们便能看到:

![InnoExtractor 文件列表](innoextractor.png "全都是加密的哦")

安装包的主体逻辑就在`CompiledCode.bin`和`install_script.iss`中.

解压出`install_script.iss`,我们可以看到这些内容[^3]:

[^3]: 你可能注意到`PasswordTest`等是注释的,这是`innoup`的推测.这些字段是编译器生成并写在header中的,不在原始`.iss`中.

```
; Created by "innounp" version 2.71.3
; Setup file: SVF_Unofficial-1.6.0tp67-windows-x64-setup.exe
; Inno Setup Version: 7.1.1 (Unicode)

[Setup]
AppName=Synthesizer V Studio Flat
AppId=SynthesizerVStudioFlat150
AppVersion=1.6.0tp67
AppMutex=SVF1.5.0.Editor,SVF1.5.0.Manager
DefaultDirName={localappdata}\Programs\Synthesizer V Studio Flat
DefaultGroupName=Synthesizer V Studio Flat
OutputBaseFilename=SVF_Unofficial-1.6.0tp67-windows-x64-setup
UninstallDisplayIcon={app}\synthv-flat.exe
Compression=lzma2
; Encryption=yes
; PasswordTest=1036791107
; EncryptionKDFSalt=26117f5648a11f1ac265b598333c2362
; EncryptionKDFIterations=220000
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
ChangesAssociations=no
ShowLanguageDialog=yes
AllowNoIcons=yes
LicenseFile=embedded\License.txt
WizardStyle=modern light
WizardImageFile=embedded\WizardImage0.png
WizardSmallImageFile=embedded\WizardSmallImage0.png
;TimeStampsInUTC=yes

[Files]
Source: "{app}\Read me.txt"; DestDir: "{app}"; Flags: ignoreversion 
Source: "{app}\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion 
Source: "{app}\audio2score-b.bin"; DestDir: "{app}"; Flags: ignoreversion 
Source: "{app}\audio2score.dnni"; DestDir: "{app}"; Flags: ignoreversion 
(下略)
```

实际逻辑则藏在`CompiledScript.bin`中.这个文件里包含的是`Pascal`字节码,更准确地说,是`RemObjects PascalScript`.

你可以像我一样继续网上冲浪并找到一大堆`ROPS`之类的老古董,并最终选定`ipfstool.NET`来反汇编出一个`CompiledCode.txt`,不过...

![InnoExtractor自带反汇编功能](deccode.png "不过这个用的也是ipfstool罢了")

拿到`CompiledCode.txt`,然后就可以丢给溜溜梅分析了.

## 溜溜梅神力

找到所有函数名:

```
READCTFBLOCK(S32, out UnicodeString, out UnicodeString)
VERIFYCTFANSWERS(TSTRINGS, out UnicodeString)
CTFANSWERCHANGED(TOBJECT Arg1)
INITIALIZEWIZARD()
NEXTBUTTONCLICK(...)
PREPARETOINSTALL(...)
```

一眼丁真,鉴定`VERIFYCTFANSWERS`为核心科技:

<details>

<summary>完整汇编(很长)</summary>

```
.function(export) BOOLEAN VERIFYCTFANSWERS(__in TSTRINGS Arg1,__out UnicodeString_2 Arg2)
	pushtype S32_2 ; StackCount = 1
	pushtype S32_2 ; StackCount = 2
	pushtype S32_2 ; StackCount = 3
	pushtype S32_2 ; StackCount = 4
	pushtype S32_2 ; StackCount = 5
	pushtype S32_2 ; StackCount = 6
	pushtype UnicodeString_2 ; StackCount = 7
	pushtype UnicodeString_2 ; StackCount = 8
	pushtype UnicodeString_2 ; StackCount = 9
	pushtype UnicodeString_2 ; StackCount = 10
	pushtype UnicodeString_2 ; StackCount = 11
	pushtype UnicodeString_2 ; StackCount = 12
	assign RetVal, BOOLEAN(0)
	assign Arg2, UnicodeString_3("")
	pushtype BOOLEAN ; StackCount = 13
	pushtype S32_2 ; StackCount = 14
	pushtype TSTRINGS ; StackCount = 15
	assign Var15, Arg1
	pushvar Var14 ; StackCount = 16
	call TSTRINGS->COUNT
	pop ; StackCount = 15
	pop ; StackCount = 14
	ne Var13, Var14, S32_2(1000)
	pop ; StackCount = 13
	sfz Var13
	pop ; StackCount = 12
	jf loc_a2
	ret
loc_a2:
	assign Var9, UnicodeString_3("50b319f60d6989a04e2925e7ba096c30438e9dff3d2925f8")
	pushtype String_3 ; StackCount = 13
	pushtype UnicodeString_3 ; StackCount = 14
	assign Var14, UnicodeString_3("SVF-TP67:")
	add Var14, Var9
	assign Var13, Var14
	pop ; StackCount = 13
	pushvar Var10 ; StackCount = 14
	call GETSHA256OFSTRING
	pop ; StackCount = 13
	pop ; StackCount = 12
	assign Var1, S32_2(0)
	pushtype BOOLEAN ; StackCount = 13
loc_175:
	le Var13, Var1, S32_2(99)
	jz loc_659, Var13
	pushtype Pointer ; StackCount = 14
	setptr Var14, Var8
	pushtype Pointer ; StackCount = 15
	setptr Var15, Var7
	pushtype S32_2 ; StackCount = 16
	assign Var16, Var1
	call READCTFBLOCK
	pop ; StackCount = 15
	pop ; StackCount = 14
	pop ; StackCount = 13
	assign Var11, UnicodeString_3("")
	assign Var2, S32_2(0)
	pushtype BOOLEAN ; StackCount = 14
loc_1ef:
	le Var14, Var2, S32_2(9)
	jz loc_42c, Var14
	assign Var3, Var1
	mul Var3, S32_2(10)
	add Var3, Var2
	assign Var4, S32_2(1363871402)
	pushtype S32_2 ; StackCount = 15
	assign Var15, Var3
	add Var15, S32_2(1)
	mul Var15, S32_2(1000003)
	add Var15, S32_2(1267611)
	xor Var4, Var15
	pop ; StackCount = 14
	pushtype UnicodeString_2 ; StackCount = 15
	pushtype UnicodeString_3 ; StackCount = 16
	assign Var16, WideChar_2("$")
	pushtype String_2 ; StackCount = 17
	pushtype UnicodeString_2 ; StackCount = 18
	pushtype S32_2 ; StackCount = 19
	assign Var19, S32_2(8)
	pushtype S32_2 ; StackCount = 20
	assign Var20, Var2
	mul Var20, S32_2(8)
	add Var20, S32_2(1)
	pushtype UnicodeString_2 ; StackCount = 21
	assign Var21, Var8
	pushvar Var18 ; StackCount = 22
	call COPY
	pop ; StackCount = 21
	pop ; StackCount = 20
	pop ; StackCount = 19
	pop ; StackCount = 18
	assign Var17, Var18
	pop ; StackCount = 17
	add Var16, Var17
	pop ; StackCount = 16
	assign Var15, Var16
	pop ; StackCount = 15
	pushvar Var5 ; StackCount = 16
	call STRTOINT
	pop ; StackCount = 15
	pop ; StackCount = 14
	xor Var5, Var4
	pushtype UnicodeString_2 ; StackCount = 15
	pushtype S32_2 ; StackCount = 16
	assign Var16, Var3
	pushtype TSTRINGS ; StackCount = 17
	assign Var17, Arg1
	pushvar Var15 ; StackCount = 18
	call TSTRINGS->STRINGS
	pop ; StackCount = 17
	pop ; StackCount = 16
	pop ; StackCount = 15
	pushvar Var12 ; StackCount = 16
	call TRIM
	pop ; StackCount = 15
	pop ; StackCount = 14
	pushtype BOOLEAN ; StackCount = 15
	pushtype UnicodeString_2 ; StackCount = 16
	pushtype S64 ; StackCount = 17
	assign Var17, Var5
	pushvar Var16 ; StackCount = 18
	call INTTOSTR
	pop ; StackCount = 17
	pop ; StackCount = 16
	ne Var15, Var12, Var16
	pop ; StackCount = 15
	sfz Var15
	pop ; StackCount = 14
	jf loc_3da
	ret
loc_3da:
	pushtype UnicodeString_3 ; StackCount = 15
	assign Var15, Var11
	add Var15, Var12
	assign Var11, Var15
	pop ; StackCount = 14
	eq Var14, Var2, S32_2(2147483647)
	jnz loc_42c, Var14
	inc Var2
	jump loc_1ef
loc_42c:
	pop ; StackCount = 13
	assign Var6, Var1
	mul Var6, S32_2(7)
	pushtype S32_2 ; StackCount = 14
	pushtype UnicodeString_2 ; StackCount = 15
	assign Var15, Var9
	pushvar Var14 ; StackCount = 16
	call LENGTH
	pop ; StackCount = 15
	pop ; StackCount = 14
	mod Var6, Var14
	pop ; StackCount = 13
	pushtype String_3 ; StackCount = 14
	pushtype UnicodeString_3 ; StackCount = 15
	assign Var15, Var10
	add Var15, WideChar_2(":")
	pushtype UnicodeString_2 ; StackCount = 16
	pushtype S64 ; StackCount = 17
	pushtype S32_2 ; StackCount = 18
	assign Var18, Var1
	add Var18, S32_2(1)
	assign Var17, Var18
	pop ; StackCount = 17
	pushvar Var16 ; StackCount = 18
	call INTTOSTR
	pop ; StackCount = 17
	pop ; StackCount = 16
	add Var15, Var16
	pop ; StackCount = 15
	add Var15, WideChar_2(":")
	pushtype String_2 ; StackCount = 16
	pushtype UnicodeString_2 ; StackCount = 17
	pushtype S32_2 ; StackCount = 18
	pushtype UnicodeString_2 ; StackCount = 19
	assign Var19, Var9
	pushvar Var18 ; StackCount = 20
	call LENGTH
	pop ; StackCount = 19
	pop ; StackCount = 18
	sub Var18, Var6
	pushtype S32_2 ; StackCount = 19
	assign Var19, Var6
	add Var19, S32_2(1)
	pushtype UnicodeString_2 ; StackCount = 20
	assign Var20, Var9
	pushvar Var17 ; StackCount = 21
	call COPY
	pop ; StackCount = 20
	pop ; StackCount = 19
	pop ; StackCount = 18
	pop ; StackCount = 17
	assign Var16, Var17
	pop ; StackCount = 16
	add Var15, Var16
	pop ; StackCount = 15
	add Var15, WideChar_2(":")
	add Var15, Var11
	add Var15, WideChar_2(":")
	pushtype String_2 ; StackCount = 16
	pushtype UnicodeString_2 ; StackCount = 17
	pushtype S32_2 ; StackCount = 18
	assign Var18, Var6
	pushtype S32_2 ; StackCount = 19
	assign Var19, S32_2(1)
	pushtype UnicodeString_2 ; StackCount = 20
	assign Var20, Var9
	pushvar Var17 ; StackCount = 21
	call COPY
	pop ; StackCount = 20
	pop ; StackCount = 19
	pop ; StackCount = 18
	pop ; StackCount = 17
	assign Var16, Var17
	pop ; StackCount = 16
	add Var15, Var16
	pop ; StackCount = 15
	assign Var14, Var15
	pop ; StackCount = 14
	pushvar Var10 ; StackCount = 15
	call GETSHA256OFSTRING
	pop ; StackCount = 14
	pop ; StackCount = 13
	eq Var13, Var1, S32_2(2147483647)
	jnz loc_659, Var13
	inc Var1
	jump loc_175
loc_659:
	pop ; StackCount = 12
	assign Arg2, Var10
	assign RetVal, BOOLEAN(1)
	ret
```

</details>

首先是外层逻辑:

```
assign RetVal, BOOLEAN(0)          ; 默认失败
assign Arg2, ""
call TSTRINGS->COUNT               ; Arg1.Count
ne Var13, Var14, 1000
jf loc_a2 ; ret                    ; Count <> 1000 -> 直接返回
assign Var9, "50b319f6...f8"       ; 48 字符的盐
... GetSHA256OfString("SVF-TP67:"+Var9) -> Var10
assign Var1, 0
loc_175:  le Var1, 99  jz loc_659   ; 外层 for i := 0..99
    READCTFBLOCK(i, Var8, Var7)
    assign Var11, ""
    assign Var2, 0
    loc_1ef: le Var2, 9  jz loc_42c ; 内层 for j := 0..9
        ...
    inc Var2
inc Var1
loc_659:  Arg2 := Var10 ; RetVal := 1
```

这是一个100*10次的循环.

然后看内层:

```
assign Var3, Var1 ; mul 10 ; add Var2        →  k := i*10 + j
assign Var4, 1363871402
assign Var15, Var3 ; add 1 ; mul 1000003 ; add 1267611
xor Var4, Var15                              →  mask := 1363871402 xor ((k+1)*1000003 + 1267611)
assign Var16, "$" ; add Var16, Copy(Var8, j*8+1, 8)
call STRTOINT                                →  v := StrToInt('$' + 8位十六进制块)
xor Var5, Var4                               →  v := v xor mask
call TRIM(Strings[k])                        →  s := Trim(Answers[k])
ne Var15, s, IntToStr(v)
sfz Var15 ; jf continue ; ret                →  if s <> IntToStr(v) then Exit(False)
add Var11, s                                 →  累加进这一组的字符串
```

得到答案公式:

```
answer[k] := IntToStr(StrToInt('$' + Copy(block, j*8+1, 8)) xor
              (1363871402 xor ((k+1)*1000003 + 1267611)));
```

而内层结束后,又看到如下逻辑:

```
assign Var6, Var1 ; mul 7
mod Var6, Length(Var9)                       →  m := (i*7) mod 48
... Copy(Var9, ...) ...                      →  segA / segB
Var15 := Var10 + ":" + IntToStr(Var1+1) + ":" + segA + ":" + Var11 + ":" + segB
call GETSHA256OFSTRING
assign Var10, Var15                          →  h := SHA256(...)
```

这是一个迭代hash,不断把上一轮的hash拼入下一轮.

原始数据来自`READCTFBLOCK`,这是一堆if:

```
.function(export) void READCTFBLOCK(__in S32_2 Arg1,__out UnicodeString_2 Arg2,__out UnicodeString_2 Arg3)
	pushtype S32_2 ; StackCount = 1
	assign Var1, Arg1
	pushtype BOOLEAN ; StackCount = 2
	eq Var2, S32_2(0), Var1
	jz loc_197, Var2
	assign Arg2, UnicodeString_3("D53C205BECFE280F66356584088F2DAFCC9E557D5BA91B4BE709EDD1E613E8BA52728B10AA1FDD66")
	assign Arg3, UnicodeString_3("5585D12C500F07F755B9C510550AFBA9533BD56955D5336655AE9DFD522D65E753D6798D543844F2")
	jump loc_96dd
loc_197:
	eq Var2, S32_2(1), Var1
	jz loc_319, Var2
	assign Arg2, UnicodeString_3("F3C0B84C6CDE174D866835017581C4F69A5C6A1680D4FCBCACEE85A384244141E9B72BFA0D63ED35")
	assign Arg3, UnicodeString_3("55A214435248C8B053AC8CE5524E315E50FA935E50F6F542541333075267B7EB55E2988D53556700")
	jump loc_96dd
loc_319:
	eq Var2, S32_2(2), Var1
	jz loc_49b, Var2
	assign Arg2, UnicodeString_3("976730905A7963C978E60731A1A89463C44FF893F62604B9732EA3FA5544701ECE6BA9B7F2A92374")
	assign Arg3, UnicodeString_3("518805F7511DE2725278BF4651B80A0A53255D04522EC2BD52D0073A5183E607542C48765524EC70")
	jump loc_96dd
loc_49b:
(下略)
```

就是根据输入的Arg1,填充Arg2与Arg3.

还原完整逻辑:

```pascal
procedure ReadCtfBlock(i: Integer; out A, B: UnicodeString);
begin
  case i of
    0:  begin A := 'D53C205B...'; B := '5585D12C...'; end;
    ...
    99: begin A := 'F0AB3670...'; B := '6E748AE7...'; end;
  end;
end;

function VerifyCtfAnswers(Answers: TStrings; out Password: UnicodeString): Boolean;
var
  i, j, k, m: Integer;
  A, B, s, acc, h: UnicodeString;
  v: Int64;
begin
  Result := False;
  Password := '';
  if Answers.Count <> 1000 then Exit;
  h := Sha256('SVF-TP67:' + SALT);
  for i := 0 to 99 do begin
    ReadCtfBlock(i, A, B);
    acc := '';
    for j := 0 to 9 do begin
      k := i * 10 + j;
      v := StrToInt('$' + Copy(B, j*8+1, 8))
           xor (1363871402 xor ((k+1)*1000003 + 1267611));
      if Trim(Answers[k]) <> IntToStr(v) then
        Exit;
      acc := acc + Trim(Answers[k]);
    end;
    m := (i * 7) mod Length(SALT);
    h := Sha256(h + ':' + IntToStr(i+1) + ':' +
                Copy(SALT, m+1, Length(SALT)-m) + ':' +
                acc + ':' +
                Copy(SALT, 1, m));
  end;

  Password := h;
  Result := True;
end;
```

`VERIFYCTFANSWER`不仅会校验我们的答案,还会生成实际送入`Inno Setup`的`XChaCha20`的密钥.

不过我们不需要去复原那个解密过程,只需要把Answers算出来就好.

于是可以写出用于生成Answers的exp脚本[^4]:

[^4]: 过程并没有这么一帆风顺,因为Pascal是从右向左压栈的,溜溜梅[^5]读错了参数顺序.

[^5]: 虽然我也没读对就是了(

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import re
import sys

SEED, MUL, ADD = 1363871402, 1000003, 1267611
M32 = 0xFFFFFFFF

def parse_blocks(txt_path):
    src = open(txt_path, encoding="utf-8", errors="replace").read()
    start = src.index(".function(export) void READCTFBLOCK")
    end = src.index(".function(export) BOOLEAN VERIFYCTFANSWERS")
    body = src[start:end]
    pairs = re.findall(
        r'assign Arg2,\s*UnicodeString_3\("([0-9A-Fa-f]+)"\)\s*\n\s*'
        r'assign Arg3,\s*UnicodeString_3\("([0-9A-Fa-f]+)"\)',
        body,
    )
    return pairs


def build_answers(pairs):
    answers = []
    for i in range(100):
        encoded = pairs[i][1]
        for j in range(10):
            k = i * 10 + j
            mask = SEED ^ (((k + 1) * MUL + ADD) & M32)
            answers.append(int(encoded[j * 8:(j + 1) * 8], 16) ^ mask)
    return answers


def main():
    txt = "CompiledCode.txt"
    out = "answers.txt"

    answers = build_answers(parse_blocks(txt))
    assert len(answers) == 1000
    assert all(10_000_000 <= v <= 99_999_999 for v in answers)

    with open(out, "w", encoding="ascii", newline="\r\n") as f:
        for v in answers:
            f.write(f"{v}\n")


if __name__ == "__main__":
    main()
```

将生成的`answer.txt`全选复制,丢到输入框,按下Next:

![安装过程完成](answer.png "做出回答!")

安装成功,在安装目录下找到`flag.txt`:

`AosumiCTF{VJBHG-HSVYF-BU0YZ-P6FGZ-HDI2U}`

在出题人的神秘网站输入兑换码,我们便拿到了这个学习版的src.

![svflat1601src.zip](file.png "神秘src")

以及作者的祝贺:

![CTF出题人的祝贺](win.png "We are the champion~")

巨龙的巢穴又添一件宝物,赛博囤积癖更重了呢(
