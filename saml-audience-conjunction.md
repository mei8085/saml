# SAML 断言受众约束的合取语义、服务身份与元数据地址

本文分析的对象是本仓库（`github.com/crewjam/saml` 及 `x/samlsp`、`x/samlidp`）中"断言里的受众限制（AudienceRestriction）如何与服务方实体身份（entityID）结合，共同决定一个**签名有效**的断言最终能被哪些服务方接受**。

结论先行：

- 协议层面，`<Conditions>` 中多个 `<AudienceRestriction>` 之间是**合取（AND）**：每个限制都必须被满足；而单个限制内部的多个 `<Audience>` 之间是**析取（OR）**：命中任一即可。
- 本实现严格按此语义做默认检查（`service_provider.go:2851-2883`），且要求至少存在一个限制。
- 因此，**多受众本身不会让签名有效的断言"跨服务误用"**——恰恰相反，多组限制只会**缩小**可接受范围；能造成跨服务接受的条件是浏览器/接收身份（entityID / ACS URL / Destination）的配置错误，或应用自定义的 `ValidateAudienceRestriction` 钩子放宽了检查。
- **元数据地址（MetadataURL）不等于服务身份**。协议身份是实体 ID（`EntityID`，saml-metadata §2.2.1）；`MetadataURL` 只是承载元数据的 URL。本包仅在 `EntityID` 为空时把 `MetadataURL` 当作实体 ID/受众的**回退值**（`firstSet(sp.EntityID, sp.MetadataURL.String())`），这是一个可配置的兼容行为，而不是"地址即身份"的协议事实。

下面区分**源码事实**（可直接从文件/行号核对）与**未取得证据的推断**（标为"推断"或"未验证"）。

---

## 1. 协议语义：受众组合是合取 + 析取

### 1.1 数据结构

`schema.go:1690-1709` 的 `Conditions` 携带一个切片：

```go
AudienceRestrictions []AudienceRestriction `xml:"urn:oasis:names:tc:SAML:2.0:assertion AudienceRestriction"`
```

`schema.go:1772-1788` 的 `AudienceRestriction` 把 XML 中的多个 `saml:Audience` 解析为 `Audience`（首个）+ `AdditionalAudiences`（其余），`AllAudiences()` 合并返回。`UnmarshalXML`（`schema.go:1811-1824`）会保留同一限制内的**全部**受众顺序。

关键点：**不同限制之间是列表（多元素），同一限制内部是列表（多 Audience）**。这两层的组合语义不同，见下。

### 1.2 默认校验逻辑（源码事实）

`service_provider.go:2851-2883`：

```go
func (sp *ServiceProvider) validateAudienceRestriction(assertion *Assertion) error {
    if sp.ValidateAudienceRestriction != nil {
        if err := sp.ValidateAudienceRestriction(assertion); err != nil {
            return classify(fmt.Errorf("audience restriction validation failed: %w", err), ErrAudienceMismatch)
        }
        return nil
    }

    audience := firstSet(sp.EntityID, sp.MetadataURL.String())
    // An assertion with no AudienceRestriction is valid at every service
    // provider trusting the IdP, so one naming this SP is required.
    if len(assertion.Conditions.AudienceRestrictions) == 0 {
        return classify(fmt.Errorf("assertion Conditions has no AudienceRestriction for %q", audience), ErrAudienceMismatch)
    }
    // Every AudienceRestriction must be satisfied, and one is satisfied when
    // any of its audiences is this SP (saml-core §2.5.1.4).
    for i := range assertion.Conditions.AudienceRestrictions {
        if !audienceRestrictionContains(&assertion.Conditions.AudienceRestrictions[i], audience) {
            return classify(fmt.Errorf("assertion Conditions AudienceRestriction does not contain %q", audience), ErrAudienceMismatch)
        }
    }
    return nil
}
```

`audienceRestrictionContains`（`service_provider.go:2876-2883`）对 `AllAudiences()` 做逐值等值比较。

因此，对断言 A 与服务方 S（其期望受众字符串 `aud(S)`）而言，默认接受条件为：

```
accept(A, S) ⇔ (ValidateAudienceRestriction == nil)
             ∧ (|A.restrictions| ≥ 1)
             ∧ ∀ r ∈ A.restrictions : ∃ a ∈ r.AllAudiences() : a == aud(S)
```

即 **`AND over restrictions` × `OR within restriction`**。这正是 SAML Core §2.5.1.4 的语义：多个 `<AudienceRestriction>` 元素逐一必须满足；每个元素内的多 `<Audience>` 是"任一即可"。

### 1.3 测试作为规格证据

- `audience_restriction_test.go:35-79`（`TestAudienceRestrictionWithMultipleAudiences`）：同一限制内把我们放在 first/middle/last 均可接受；都不含我们则拒绝；非 SAML 命名空间下的 `Audience` 不计入。
- `audience_restriction_test.go:137-203`（`TestAudienceRestrictionsAllMustBeSatisfied`）：两个限制，只要有一个不包含我们即拒绝（`second does not name us`、`first does not name us`）；两个都包含我们（即使还列了别人）则接受。
- `required_conditions_test.go:68-76`：无 AudienceRestriction 必须被拒绝。
- `spec_core_assertions_test.go:187-...`：受众按 §1.3.1 做**精确二进制比较**（大小写、尾斜杠、空格差异都会导致 `ErrAudienceMismatch`）。

### 1.4 等值比较的严格性（对"别名"问题的直接含义）

`audienceRestrictionContains` 使用 `v.Value == audience`，无任何规范化、大小写折叠或 URL 解析。结合 `spec_core_assertions_test.go` 的用例，这意味着：

- `https://SP.example.com/metadata`、`https://sp.example.com/metadata/`、尾部空格都与 `https://sp.example.com/metadata` **不相等**。
- 因此"实体别名"在受众检查这一层**没有别名等价**：受众值必须与 `aud(S)` 逐字节相同。任何"别名"只能表现为：多个受众里出现不同字符串，或应用用钩子自己实现等价，或在 IdP 端把别名都写进受众集合。

此为协议事实 + 源码事实；应用是否应当把某两个字符串视为同一身份，属于应用的责任（见第 3 节）。

---

## 2. 签名可信的断言在什么配置下仍可能跨服务误用

先明确"签名可信"的含义：谓词 `validateAssertion` 只有在签名通过之后才会被调用。调用链：

- HTTP-POST/SimpleSign：`parseXMLResponse` → `parseResponse` → `parseReceivedResponse` → `parseReceivedAssertion`（`service_provider.go:2227`，先 `sp.validatedElement`，再 `unmarshalElement`，最后 `sp.validateAssertion`）。
- 摘要：`parseReceivedResponse`（`service_provider.go:1935`）先校验 Response 签名/`Destination`/`InResponseTo`/`Issuer`/`Status`，再解析断言；`parseReceivedAssertion` 先校验断言签名，再 `validateAssertion`（`service_provider.go:2256`）。

即：**签名校验在受众校验之前**，`validateAssertion` 内部再逐项检查 issuer、Subject、bearer confirmation、时间、未知条件、OneTimeUse、受众、AuthnContext（`service_provider.go:2464-2532`）。

在这种前提下，仍可能"跨服务误用"的配置，按责任归属分类：

### 2.1 接收身份配置错误（应用责任，非协议缺陷）

1. **`EntityID` 与 `MetadataURL` 回退值被误用为"同一身份"**（`service_provider.go:2859`）。
   - 当 `EntityID==""` 时，`aud(S)=MetadataURL.String()`。一个部署若期望受众是"元数据地址"，而 IdP 发出的受众是该部署的真实实体 ID（或反过来），就会导致拒绝；反之，若两套部署共享同一 `MetadataURL` 而 `EntityID` 不同却被某个配置设成空，它们会**接受同一受众字符串**。
   - 这属于配置事实：回退让"地址"临时充当"身份"，但二者是两个不同概念。源码事实见第 4 节。
2. **`AcsURL`/`Destination` 与接收身份不一致**。`parseReceivedResponse` 的 Destination 校验（`service_provider.go:1959-1967`）允许 `Destination` 等于 `currentURL` 或 `AcsURL`；`validateBearerSubjectConfirmationData`（`service_provider.go:2829-2831`）要求 `Recipient == AcsURL`。如果有两个服务方共享同一 ACS URL（例如同一反向代理下的多租户路由在 ACS 处才分流），那么**断言层面的受众检查仍以各 Config 的 `EntityID` 为准**，不会因为共享 ACS 而放宽。但若应用在 ACS 层用"请求里的 RelayState/其他未认证字段"来选择验证用的 `ServiceProvider`，便可能把断言送到错误的逻辑服务方——这是应用选择身份的责任（参见 `x/samlsp/issuer.go:27-50` 的 `WithExpectedIssuer` 专门解决此问题）。
3. **`MetadataURL` 指向聚合元数据 / 同一证书签发给多个 entity**。本包不把证书或地址当作身份：`checkResponseIssuer`（`service_provider.go:2064-2079`）与 `validateAssertion`（`service_provider.go:2474-2483`）都要求 Issuer 精确等于 `IDPMetadata.EntityID`。因此"同一 IdP 证书"并不会使另一个 entityID 被接受——但**应用若把 `IDPMetadata` 换成另一个（同证书不同 entityID）的元数据**，则是在配置层面替换了受托身份，受众检查也随之变成另一服务的实体 ID。

### 2.2 应用自定义钩子放宽（`ValidateAudienceRestriction`）

源码事实（`service_provider.go:2852-2857`）：只要 `sp.ValidateAudienceRestriction != nil`，**默认逻辑完全不执行**——包括"至少一个限制"的要求。钩子返回 `nil` 时，`validateAudienceRestriction` 直接返回 `nil`，随后 `validateAssertion` 继续检查 AuthnContext 并通过。

测试证据：
- `required_conditions_test.go:79-92`：钩子返回 nil 时，**没有 AudienceRestriction** 的断言也被接受。
- `audience_restriction_test.go:194-202`：两个限制中只有一个包含我们，钩子返回 nil 时仍被接受。
- `errors_test.go:201-209`：钩子错误被包装为 `ErrAudienceMismatch`（`errors.Is(err, hookErr)` 仍为真），说明钩子失败与默认失败共享同一错误分类。

`x/samlsp/doc.go:54-57` 与 `x/samlsp/example_config_test.go:123-146` 明确示范了这种"接受任意受众"的用法。**这是应用在协议之上的自定义受众检查**，一旦 `return nil`，签名有效但受众未指向本服务的断言会被接受——这正是"签名可信 + 宽松钩子 ⇒ 跨服务误用"的最直接来源。责任在应用，不在协议，也不在本包的默认逻辑。

> 重要区分：协议规定的受众语义只看 `AudienceRestriction` 元素的内容；本包的 `ValidateAudienceRestriction` 是**应用自定义扩展点**，可以完全替代、而非仅补充默认检查。源码注释（`service_provider.go:307-313`）也把它描述为 "override the default audience validation"。

### 2.3 属性查询（另有一条独立的"受众收紧"路径）

`validateAttributeQueryAssertion`（`service_provider_attribute_query.go:501-537`）也调用同一个 `validateAudienceRestriction`（同一行 536），因此钩子对登录与属性查询**同时生效**。`x/samlsp` 的 `QueryAttributes` 通过 `ServiceProviderOption` 也能设置该钩子（`x/samlsp/attribute_query.go` 的 `queryOptions.sp`）。这意味着一个本意放宽登录受众的钩子会**顺带放宽属性查询**——属应用责任，但容易被忽视。

### 2.4 多断言 / 多限制的边界

- 未签名 Response 只允许一个 Assertion/EncryptedAssertion（`service_provider.go:2008-2011`），多则拒绝。
- 已签名 Response 携带多个断言时，**仅第一个**被返回（`service_provider.go:2048-2055`）；但**每个**断言在解析阶段都已各自通过 `validateAssertion`（`service_provider.go:2019-2039`）。因此"第一个"总是已经满足受众合取条件的那一个，不会出现"未经受众校验就返回"。
- 属性查询会对**全部**断言调用 `validateAttributeQueryAssertion`（`service_provider_attribute_query.go:304-316` 与 312-316 的 `consumeAssertion`）。任一断言受众不符即整体拒绝。

### 2.5 不构成跨服务误用、但需明确"协议不管"的情形

- `ProxyRestriction`（`schema.go:1850-1869`）：被解析与暴露，但 `validateAssertion` 不据此拒绝（`spec_core_assertions_test.go:577-590` 明确"对依赖方自身始终有效，Count=0 也不例外"）。它不是受众合取的一部分，**也不由本包实施"代理次数限制"**；应用若要实施，须自行读取 `Conditions.ProxyRestriction`。这是"协议语义 vs 应用责任"的又一处分界。
- `OneTimeUse`：仅在有 `ReplayCache` 时可执行；无 `ReplayCache` 且 `RejectUnknownConditions` 时拒绝（`service_provider.go:2566-2571`）。这与受众无关，但在"断言可被另一服务重放"的场景中与接收身份选择相关。
- `Advice` 内的断言不被信任/校验（`schema.go:1313-1322` 注释），不会进入受众判定。

---

## 3. "受众组合语义"与"应用自定义受众检查"的责任划分

| 层面 | 谁负责 | 源码中的体现 | 可否替代默认 |
|---|---|---|---|
| 多 `<AudienceRestriction>` 合取、单限制内多 `<Audience>` 析取 | 协议（SAML Core §2.5.1.4） | `service_provider.go:2865-2871`；测试 `audience_restriction_test.go:137-192` | 默认实现遵循协议 |
| 至少一个 `<AudienceRestriction>` | 协议（Web Browser SSO 配置文件；本实现按规范收紧） | `service_provider.go:2860-2864`；测试 `required_conditions_test.go:68-76` | 默认实现要求 |
| 受众值的精确等值（大小写/尾斜杠/空白敏感） | 协议 §1.3.1 + 本实现 | `service_provider.go:2876-2883`；`spec_core_assertions_test.go:187-...` | 默认实现严格 |
| "本 SP 的受众是什么"（EntityID vs MetadataURL 回退） | 部署配置 + 协议身份模型 | `service_provider.go:2859`；`service_provider.go:88-89,151-153` 字段注释 | 配置决定 |
| 应用自定义受众判定（别名、聚合、特例） | **应用** | `service_provider.go:307-313,2852-2857`；`x/samlsp/doc.go:54-57` | **完全替代默认** |
| `ProxyRestriction/Advice/其他扩展条件` 的业务含义 | **应用** | `schema.go:1850-1869`；`service_provider.go:2541-2571` | 本包不实施（Ext 条件可被 `RejectUnknownConditions` 拒绝） |
| 选择对哪个 IdP / 哪个 SP 身份验证（多租户） | **应用** | `x/samlsp/issuer.go:27-50`；`example/multitenant/app.go:166-206` | 应用必须显式约束 |

核心结论：**受众组合语义由协议定义，默认实现忠实执行；但"受众字符串是什么、如何比较、是否额外放宽"由应用/配置决定。** 把两者混同会导致两类错误：
1. 认为多受众"更宽松"——实际上合取只会更窄；
2. 认为签名可信就够了——忽略了钩子或 EntityID/MetadataURL 配置把身份判断挪了位。

---

## 4. 元数据地址变化是否等于服务身份变化？

**不等于。** 源码事实与协议模型如下：

1. **实体 ID 与元数据地址是两个字段**（`service_provider.go:87-89,151-153`）：
   - `EntityID string`，注释 "Entity ID is optional - if not specified then MetadataURL will be used"。
   - `MetadataURL url.URL`，注释 "the full URL to the metadata endpoint on this host"。
2. **回退规则**：`firstSet(sp.EntityID, sp.MetadataURL.String())` 出现 7 处（`service_provider.go` 中 774/1083/1112/2859/3230/3468；`service_provider_attribute_query.go:578` 的 `entityID()`）。即**仅当 `EntityID==""`** 时，MetadataURL 才被用作：元数据发布 entityID（774）、请求 Issuer（1083/1112/3230/3468）、受众期望值（2859）、属性查询的默认 `SPNameQualifier`（578/568）。
3. **元数据自身发布的 entityID**：`Metadata()` 的 `EntityID: firstSet(sp.EntityID, sp.MetadataURL.String())`（`service_provider.go:774`）。所以当 `EntityID` 非空时，MetadataURL 改变**不会改变**发布的实体 ID；当 `EntityID` 为空时，改变 MetadataURL 会改变实体 ID（因为它是回退源）。
4. **IdP 侧同样把"元数据地址"当实体 ID**：`idp.entityID()` 返回 `idp.MetadataURL.String()`（`identity_provider.go:768-770`），IdP 元数据 EntityID 取 `idp.entityID()`（`identity_provider.go:657`）。这是**实现约定**，不是协议要求"地址即身份"；`x/samlidp` 也走这条约定（`x/samlidp/config.go` 中 `MetadataURL` 只是端点地址）。
5. **协议身份模型**（SAML Metadata §2.2.1）：实体由其 `entityID` 属性标识，`entityID` 应是该实体元数据所在 URL（**约定**），但语义身份是 `entityID` 字符串，而非可变地址。地址迁移（换域名、换路径、CDN）**不自动等于**身份迁移；是否迁移身份取决于 `entityID` 字符串是否改变。
6. **协议比较是精确字符串比较**：受众（`service_provider.go:2880`）、Issuer（`service_provider.go:2478`、`2064-2079`）、Destination（`service_provider.go:1960-1966`）都按字节比较。因此"地址变了但 entityID 没变"在协议上仍是同一服务身份；"entityID 变了"则是不同身份，即使同名主机。

**因此，在分析中应明确两种"变化"：**
- **端点/地址变化**（`MetadataURL`、`AcsURL`、`SloURL` 变化）：影响元数据获取位置、Destination/Recipient 校验、回退值来源；**不必然**影响协议身份，除非 `EntityID` 为空（回退随地址漂移）。
- **身份变化**（`EntityID` 字符串变化）：改变受众期望、Issuer 接受集合、`SPNameQualifier` 默认值、以及多租户下的回放键与账号键。

**未取得证据的部分**：本仓库没有运行期部署配置，无法断言某个具体部署的 `EntityID` 是否随域名迁移而改动；上述结论仅基于源码与协议模型。关于"IdP 管理员在 SP 注册表里以 entityID 还是 URL 登记 SP"这一外部事实，本仓库代码不涉及（`x/samlidp` 的 `ServiceProviderProvider` 以 `GetServiceProvider(r, serviceProviderID)` 接口抽象，具体实现由应用提供，见 `identity_provider.go:1024-1042`、`1292-1321`）。

---

## 5. 保持合法多受众登录的策略

"合法多受众登录"指：同一签名有效的断言同时被**多个合法服务方**接受（例如同一归属组（affiliation）下的多个 SP，或同一逻辑服务跨多个域名/端点的部署）。在合取语义下，要让多个 SP 都接受，必须让**每个** AudienceRestriction 都包含**每个** SP 的受众字符串——这实际上等价于所有 SP 的受众都出现在每个限制里，或使用应用自定义钩子实现组内等价。

### 5.1 策略 A：把同一身份的受众做成"每个限制都包含"（推荐，协议中立）

- IdP 端在生成断言时，对每个限制都写入该服务组全体成员（或至少目标 SP 组）的受众字符串。由于合取只要求"每个限制都含我"，任何成员都能接受。
- 本包默认实现**不做跨限制去重或合并**（源码事实：仅逐限制检查），所以这是 IdP 产出侧的责任，而不是 SP 侧放宽。
- 优点：不需要任何 `ValidateAudienceRestriction` 钩子；严格校验仍然保留，跨组误用仍被阻止。

### 5.2 策略 B：归属组 + `SPNameQualifier`（协议提供、本仓库已支持）

- `x/samlidp` 的 `WithAffiliation`（`x/samlidp/config.go:338-372`）允许 SP 以"归属组 ID"作为 `SPNameQualifier`；成员组内共享同一名称空间下的 persistent NameID（`x/samlidp/nameid.go:47-113`）。
- `x/samlsp` 的 `WithSPNameQualifier`（`x/samlsp/authn.go:202-212`）让 SP 请求该归属组的名称空间。
- **注意：`SPNameQualifier` 属于 Subject/NameID 身份维度，不是 AudienceRestriction**。受众检查（`validateAudienceRestriction`）完全不看 `SPNameQualifier`；`NameID` 的 `SPNameQualifier` 只在属性查询的 NameID 等值（`service_provider_attribute_query.go:565-574`）与 SLO 的 `Matches`（`x/samlsp/slo/slo.go:346-370`）中参与比较。因此"归属组"不能替代受众合取，只能与策略 A 同时使用，用于让**账号身份**在组内共享。
- 源码证据：`x/samlsp/assertion.go:230-287` 的 `SubjectKeyParts` 明确把 `SPNameQualifier` 纳入用户键，并在缺省时回退到 `SPEntityID`。多个 SP 若都接受同一归属组 `SPNameQualifier`，其 `SubjectKey` 相同（`Issuer`+`NameQualifier`+`SPNameQualifier`+`Format`+`Value` 全部一致）。

### 5.3 策略 C：应用自定义钩子（仅在无法修改 IdP 产出时）

- 用 `ValidateAudienceRestriction` 实现"组内任一受众即可"或"等价别名"判定。
- 风险：钩子**完全替代**默认检查，连"至少一个限制"的要求也会丢失（见 2.2）。若要保留最低限度，钩子内部应自行实现：
  ```
  len(restrictions) ≥ 1 ∧ ∀ r : ∃ a ∈ r.AllAudiences() : memberOfMyGroup(a)
  ```
  其中 `memberOfMyGroup` 必须使用**预置的白名单**，不能依赖未认证输入（如 RelayState、客户端可改的请求头）来动态决定"我属于哪个组"。
- 该路径下，签名可信不再自动意味着"受众指向我"；安全性由钩子的白名单正确性承担。

### 5.4 对现有调用的影响（收紧策略的后果）

按源码逐项判断（**源码事实**）：

1. **IdP 只发单一受众的既有集成**：无影响。默认逻辑本来只要求每个限制都含本 SP 受众；若不改变 IdP 产出，任何更严格的 SP 侧策略都不会破坏单一受众场景。
2. **IdP 发多受众、但**每个限制都含本 SP 的既有集成**：无影响（默认逻辑已接受）。
3. **IdP 发多受众、但**只有部分限制含本 SP**：默认逻辑本来就拒绝（`audience_restriction_test.go:161-175`），因此这不是"收紧导致的回归"，而是"现状本就拒绝"。这类集成之所以"能用"，只可能是：(a) 应用设置了 `ValidateAudienceRestriction` 钩子（`return nil` 或自定义）；或 (b) 断言的 `EntityID`/`MetadataURL` 回退使 `aud(S)` 恰好等于某个别名字符串。收紧（移除钩子、固定 `EntityID`）会使这些集成失败。
4. **依赖 `EntityID` 为空、以 `MetadataURL` 作为受众的部署**：一旦收紧为"必须有显式 `EntityID`"，凡是 IdP 里按旧地址字符串发受众的都会失败。源码层面：`firstSet` 回退是公开字段行为（`service_provider.go:88-89`），没有"必须设置 `EntityID`"的强制校验（`x/samlsp` 的 `New` 只拒绝空 entityID，`x/samlsp/config.go:92-95`；核心包允许 `EntityID` 为空）。
5. **属性查询调用**：与登录共享同一钩子（`service_provider_attribute_query.go:536`），收紧或放宽都同时作用于两者，已有调用若只对登录设了钩子，会意外改变属性查询行为（源码事实：`sp.ValidateAudienceRestriction` 同一字段）。
6. **`ProxyRestriction`**：默认不实施。若收紧为"必须实施代理次数限制"，需要应用自行读取并拒绝；本包无此开关，属于新增应用逻辑，不影响默认路径（源码事实：`schema.go:1850-1869` 只有解析/序列化，`validateAssertion` 无 ProxyRestriction 分支）。

**未取得证据 / 未验证的部分**：
- 具体生产 IdP 是否会对同一断言发多组限制、每组含哪些受众——本仓库只有测试夹具与 `testdata/entra_id_gen` 之类单受众样例（`testdata/TestSPMultipleAssertions` 是双断言而非双限制），**不能**据此断言现实 IdP 普遍发多限制。
- 各消费方（`docs/x-samlsp-consumers/*.patch`）是否实际设置 `ValidateAudienceRestriction`：检索显示**本仓库移植补丁没有设置**该钩子（仅 `x/samlsp/doc.go` 示例与测试中出现），因此"现有调用被钩子放宽"在本仓库证据范围内**未成立**；但外部真实代码是否如此，超出本仓库证据。
- 端口/协议层"地址迁移是否导致 IdP 注册失效"取决于 IdP 管理面，本仓库无证据。

---

## 6. "每组受众限制共同决定最终可接受的服务身份"——精确表述

把断言 `A` 与服务方 `S` 的接受关系写成合取范式（默认实现）：

```
accept(A, S) ⇔ sigOK(A)                                   // 签名在 validateAssertion 之前已校验
             ∧ issuerOK(A, S.idpEntityID)                 // service_provider.go:2474-2483
             ∧ timeOK(A)                                  // 2468-2472, 2507-2518
             ∧ subjectOK(A)                               // 2484-2488, 2325-2335
             ∧ bearerOK(A, S.acsURL, S.requestIDs)        // 2493, 2800-2848
             ∧ conditionsOK(A)                            // 2519-2524
             ∧ ( |A.restrictions| ≥ 1 )
             ∧ ∀ r ∈ A.restrictions : S.audience ∈ r.AllAudiences()   // 2859-2871
             ∧ authnContextOK(A, S)                       // 2529
```

其中 `S.audience = firstSet(S.EntityID, S.MetadataURL.String())`。

- 若应用设置了 `ValidateAudienceRestriction`，则上面受众那一行与 `|restrictions| ≥ 1` 整块被替换为 `hook(A) == nil`。
- 因此"最终可接受的服务身份"是 `{ S | ∀ r∈A.restrictions : aud(S) ∈ r }` 的子集；多组限制之间是交集，组内多受众是并集。**组越多、组内受众越少，可接受的服务身份集合越小。**

对攻击/误用面的推论：

- 签名可信但每限制都含 **攻击者所服务方** 的受众，说明 IdP 确实为该服务方签发了该断言；这不是 SP 校验缺陷，而是 IdP 授权范围问题。
- 签名可信但**某一限制不含本 SP**，默认实现拒绝；若被接受，必然是钩子放宽（应用责任）。
- 签名可信、`aud(S)` 因 `EntityID` 为空而等于 `MetadataURL`，而 `MetadataURL` 与真实身份不一致（例如多个逻辑服务共用同一元数据 URL），则会**按地址字符串相撞**——这是配置责任，见第 4 节。

---

## 7. 关键源码索引

| 主题 | 位置 |
|---|---|
| Conditions / AudienceRestriction 结构 | `schema.go:1690-1709`, `1772-1824` |
| 默认受众校验（合取+析取） | `service_provider.go:2851-2883` |
| 钩子注释（替代默认） | `service_provider.go:307-313` |
| `firstSet` 与 `entityID()` 回退 | `service_provider.go:4072-4078`, `service_provider_attribute_query.go:576-579` |
| 元数据发布 entityID 回退 | `service_provider.go:774` |
| 请求 Issuer 回退 | `service_provider.go:1083,1112,3230,3468` |
| 登录校验总流程 | `service_provider.go:2464-2532` |
| 属性查询中的受众校验 | `service_provider_attribute_query.go:501-537` |
| 签名校验先于断言解析 | `service_provider.go:1935-2055`, `2227-2261` |
| Destination / Recipient 校验 | `service_provider.go:1959-1967`, `2829-2831` |
| Issuer 精确比较 | `service_provider.go:2064-2079`, `2474-2483` |
| 多限制/多受众测试 | `audience_restriction_test.go:35-203` |
| 无限制必拒测试 | `required_conditions_test.go:68-76` |
| 钩子放宽测试 | `required_conditions_test.go:79-92`, `audience_restriction_test.go:194-202` |
| 精确比较测试 | `spec_core_assertions_test.go:187-...` |
| IdP 侧实体 ID 约定 | `identity_provider.go:768-770`, `657`, `1762-1766` |
| IdP 归属组（SPNameQualifier） | `x/samlidp/config.go:338-372`, `x/samlidp/nameid.go:47-113` |
| SP 请求归属组 | `x/samlsp/authn.go:202-212` |
| 用户键（含 SPNameQualifier） | `x/samlsp/assertion.go:230-287` |
| SLO NameID 等值 | `x/samlsp/slo/slo.go:346-370` |
| 多租户期望 Issuer | `x/samlsp/issuer.go:27-50`, `example/multitenant/app.go:166-206` |

---

## 8. 方法与证据边界

- 上述"源码事实"均来自工作区当前分支 `task/575` 的静态阅读，并通过本地工具链运行相关测试复核：`go test -run 'TestAudience|TestValidateAssertionRequiresAudience|TestSpecCore_1_3_1_Audience' ./...`（`github.com/crewjam/saml` 包）通过。
- 一次性的探针测试（未保留）验证了三个退化事实：(a) `EntityID` 与 `MetadataURL` 均为空时，空受众限制（`<AudienceRestriction/>` 或 `<Audience></Audience>`）会被接受（因为 `aud(S)==""`）；(b) `EntityID="urn:example:sp"` 时，`MetadataURL` 字符串不再被接受为受众；(c) 钩子返回 nil 时无限制断言被接受。该探针文件已删除，未进入提交。
- 未验证/无证据的部分已在上文各节以"未取得证据""未验证""推断"标注，主要是：现实 IdP 产出多限制的频率、外部消费方是否实际启用钩子、部署侧 entityID 变更流程、以及 IdP 管理面的 SP 注册语义。本仓库不包含这些外部环境的事实。
