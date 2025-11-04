<?php
/**
 * OidcTypechoPlugin 插件
 * 
 * @package OidcTypecho
 * @author 萧瑟
 * @version 1.3.0
 */
class OidcTypecho_Action extends Typecho_Widget implements Widget_Interface_Do
{
    // ==================== 公共接口方法 ====================

    /**
     * 实现 Widget_ActionInterface 接口的 action 方法
     */
    public function action()
    {
        // 必须实现此方法，但我们不需要在此处添加任何逻辑
    }

    /**
     * 执行接口
     */
    public function execute()
    {
    }

    // ==================== 公共操作方法 ====================

    /**
     * 登录跳转
     */
    public function login()
    {
        // 安全检查：建议在 HTTPS 下使用
        $this->checkHttps();

        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 检查配置是否完整
        if (empty($pluginConfig->discoveryUrl) && (empty($pluginConfig->oauthUrl) || empty($pluginConfig->clientId))) {
            $this->loginError('OIDC 配置不完整，请联系管理员');
        }

        // 确保 session 已启动
        $this->startSession();

        // 生成 state 和 nonce 参数
        $state = bin2hex(random_bytes(16));
        $nonce = bin2hex(random_bytes(16));

        // 将 state 和 nonce 存储到 Session 中，有效期 5 分钟
        $_SESSION['oidc_state'] = array(
            'value' => $state,
            'expires_at' => time() + 300
        );
        $_SESSION['oidc_nonce'] = array(
            'value' => $nonce,
            'expires_at' => time() + 300
        );

        // 构建授权 URL
        $redirectUri = $options->index . '/oidc/callback';

        // 如果配置了发现文档 URL，使用动态获取的授权端点
        if (!empty($pluginConfig->discoveryUrl)) {
            $discoveryData = $this->getDiscoveryData($pluginConfig->discoveryUrl);
            if ($discoveryData && isset($discoveryData['authorization_endpoint'])) {
                $authorizeUrl = $discoveryData['authorization_endpoint'];
            } else {
                $this->loginError('无法获取 OIDC 授权端点');
            }
        } else {
            // 使用手动配置的 URL
            $authorizeUrl = rtrim($pluginConfig->oauthUrl, '/') . '/oauth2/auth';
        }

        $authorizeUrl .= '?client_id=' . urlencode($pluginConfig->clientId);
        $authorizeUrl .= '&response_type=code';
        $authorizeUrl .= '&redirect_uri=' . urlencode($redirectUri);
        $authorizeUrl .= '&scope=' . urlencode($pluginConfig->scope);
        $authorizeUrl .= '&state=' . urlencode($state);
        $authorizeUrl .= '&nonce=' . urlencode($nonce);

        // 重定向到 OAuth2 授权页面
        $this->response->redirect($authorizeUrl);
    }

    /**
     * 回调处理
     */
    public function callback()
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 获取 code 和 state
        $code = $this->request->get('code');
        $state = $this->request->get('state');

        if (empty($code)) {
            $error = $this->request->get('error');
            $errorDescription = $this->request->get('error_description');
            // 记录详细错误到日志（如果需要）
            error_log("OIDC 授权失败: {$error} - {$errorDescription}");
            $this->loginError('授权失败，请重试');
        }

        // 验证 state 参数
        if (!$this->verifyState($state)) {
            $this->loginError('State 验证失败，可能存在 CSRF 攻击');
        }

        // 获取 token（包含 ID Token）
        $tokenData = $this->getAccessToken($code, $state);

        if (empty($tokenData) || empty($tokenData['id_token'])) {
            $this->loginError('获取 ID Token 失败');
        }

        // 验证并解析 ID Token
        $userInfo = $this->verifyIdToken($tokenData['id_token']);
        if (empty($userInfo)) {
            $this->loginError('验证 ID Token 失败');
        }

        // 处理用户登录
        $this->processUserLogin($userInfo);

        //echo $code;

    }

    /**
     * 解绑 OIDC 账户
     */
    public function unbind()
    {
        // 检查用户是否登录
        $user = Typecho_Widget::widget('Widget_User');
        if (!$user->hasLogin()) {
            $this->response->redirect(Typecho_Common::url('admin/login.php', $this->options->index));
            exit;
        }

        // CSRF 保护
        Typecho_Widget::widget('Widget_Security')->protect();

        $bindingId = $this->request->get('binding_id');
        if (empty($bindingId)) {
            $bindingId = $this->request->post('binding_id');
        }
        $bindingId = intval($bindingId);

        if ($bindingId <= 0) {
            Typecho_Widget::widget('Widget_Notice')->set(_t('无效的绑定ID'), 'error');
            $this->response->redirect(Typecho_Common::url('admin/extending.php?panel=OidcTypecho%2FPanel.php', $this->options->index));
            exit;
        }

        try {
            $db = Typecho_Db::get();
            $prefix = $db->getPrefix();

            // 确保只能解绑自己的账户
            $db->query(
                $db->delete($prefix . 'oidc_bindings')
                    ->where('id = ?', $bindingId)
                    ->where('uid = ?', $user->uid)
            );

            Typecho_Widget::widget('Widget_Notice')->set(_t('解绑成功'), 'success');
        } catch (Exception $e) {
            error_log('OIDC 解绑错误: ' . $e->getMessage());
            Typecho_Widget::widget('Widget_Notice')->set(_t('解绑失败: ') . $e->getMessage(), 'error');
        }

        // 重定向回管理面板
        $this->response->redirect(Typecho_Common::url('admin/extending.php?panel=OidcTypecho%2FPanel.php', $this->options->index));
        exit;
    }

    // ==================== 私有核心业务方法 ====================

    /**
     * 处理用户登录
     * 
     * @param array $userInfo 用户信息
     */
    private function processUserLogin($userInfo)
    {
        // 检查是否有 sub 字段
        if (empty($userInfo['sub'])) {
            $this->loginError('用户信息中缺少 sub 字段');
        }

        // 检查是否有 iss 字段（OIDC issuer，作为 provider 标识）
        if (empty($userInfo['iss'])) {
            $this->loginError('用户信息中缺少 iss 字段');
        }

        $sub = $userInfo['sub'];
        $iss = $userInfo['iss']; // OIDC Issuer
        $db = Typecho_Db::get();
        $prefix = $db->getPrefix();

        // 查找绑定关系（使用 iss + sub 组合）
        try {
            $binding = $db->fetchRow(
                $db->select('uid')->from($prefix . 'oidc_bindings')
                    ->where('iss = ?', $iss)
                    ->where('sub = ?', $sub)
            );

            if ($binding) {
                // 找到绑定，重新生成 Session ID（防止 Session 固定攻击）
                session_regenerate_id(true);

                // 直接登录
                $user = Typecho_Widget::widget('Widget_User');
                $user->simpleLogin($binding['uid'], false);

                if ($user->hasLogin()) {
                    // 登录成功，跳转到后台
                    $adminUrl = Typecho_Common::url('admin/', $this->options->index);
                    $this->response->redirect($adminUrl);
                } else {
                    $this->loginError('登录失败，请重试');
                }
            } else {
                // 未找到绑定关系，需要先绑定
                $this->handleBinding($userInfo);
            }
        } catch (Exception $e) {
            error_log('OIDC 登录错误: ' . $e->getMessage());
            $this->loginError('登录过程中发生错误,请稍后重试');
        }
    }

    /**
     * 处理绑定流程
     * 
     * @param array $userInfo 用户信息
     */
    private function handleBinding($userInfo)
    {
        // 检查用户是否已经登录
        $user = Typecho_Widget::widget('Widget_User');

        if ($user->hasLogin()) {
            // 用户已登录，直接执行绑定
            $this->performBinding($userInfo, $user->uid);
            return;
        }

        // 用户未登录，提示需要先登录
        $this->loginError('请先登录 Typecho 账户，然后在 OIDC 账户绑定管理页面进行绑定');
    }

    /**
     * 执行绑定操作
     * 
     * @param array $userInfo OIDC 用户信息
     * @param int $uid Typecho 用户 ID
     */
    private function performBinding($userInfo, $uid)
    {
        try {
            $db = Typecho_Db::get();
            $prefix = $db->getPrefix();

            // 检查是否已经绑定（使用 iss + sub 组合）
            $existingBinding = $db->fetchRow(
                $db->select()->from($prefix . 'oidc_bindings')
                    ->where('iss = ?', $userInfo['iss'])
                    ->where('sub = ?', $userInfo['sub'])
            );

            if ($existingBinding) {
                $this->loginError('该 OIDC 账户已被绑定到其他账户');
            }

            // 创建绑定
            $db->query(
                $db->insert($prefix . 'oidc_bindings')
                    ->rows(array(
                        'uid' => $uid,
                        'iss' => $userInfo['iss'],
                        'sub' => $userInfo['sub'],
                        'created_at' => time()
                    ))
            );

            // 确保用户已登录
            $user = Typecho_Widget::widget('Widget_User');
            if (!$user->hasLogin()) {
                $user->simpleLogin($uid, false);
            }

            // 添加成功提示
            Typecho_Widget::widget('Widget_Notice')->set(_t('OIDC 账户绑定成功'), 'success');

            // 绑定成功，跳转到 OIDC 绑定管理面板
            $panelUrl = Typecho_Common::url('admin/extending.php?panel=OidcTypecho%2FPanel.php', $this->options->index);
            $this->response->redirect($panelUrl);

        } catch (Exception $e) {
            error_log('OIDC 绑定错误: ' . $e->getMessage());
            $this->loginError('绑定过程中发生错误: ' . $e->getMessage());
        }
    }

    // ==================== 私有 OIDC 协议方法 ====================

    /**
     * 获取访问令牌和 ID Token
     * 
     * @param string $code 授权码
     * @param string $state state 参数
     * @return array|false 包含 access_token 和 id_token 的数组或 false
     */
    private function getAccessToken($code, $state)
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 确定 token 端点 URL
        if (!empty($pluginConfig->discoveryUrl)) {
            $discoveryData = $this->getDiscoveryData($pluginConfig->discoveryUrl);
            if ($discoveryData && isset($discoveryData['token_endpoint'])) {
                $tokenUrl = $discoveryData['token_endpoint'];
            } else {
                return false;
            }
        } else {
            $tokenUrl = rtrim($pluginConfig->oauthUrl, '/') . '/oauth2/token';
        }

        $redirectUri = $options->index . '/oidc/callback';

        // 构建请求头
        $authString = $pluginConfig->clientId . ':' . $pluginConfig->clientSecret;
        $authHeader = 'Basic ' . base64_encode($authString);

        $headers = array(
            'Authorization: ' . $authHeader,
            'Content-Type: application/x-www-form-urlencoded'
        );

        // 构建请求体
        $postData = array(
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'scope' => $pluginConfig->scope
        );

        // 发送请求
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $tokenUrl);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($postData));
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_TIMEOUT, 30);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 10);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlError = curl_error($ch);
        curl_close($ch);

        if (!empty($curlError)) {
            error_log('OIDC: 获取 Token 失败 - ' . $curlError);
        }

        if ($httpCode != 200 || empty($response)) {
            return false;
        }

        $responseData = json_decode($response, true);

        if (json_last_error() !== JSON_ERROR_NONE || empty($responseData['id_token'])) {
            return false;
        }

        return $responseData;
    }

    /**
     * 验证并解析 ID Token
     * 
     * @param string $idToken ID Token (JWT)
     * @return array|false 用户信息数组或 false
     */
    private function verifyIdToken($idToken)
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 解析 JWT（ID Token）
        $parts = explode('.', $idToken);
        if (count($parts) !== 3) {
            error_log('OIDC: ID Token 格式错误');
            return false;
        }

        // 验证 JWT 签名
        if (!$this->verifyJwtSignature($idToken, $parts)) {
            error_log('OIDC: ID Token 签名验证失败');
            return false;
        }

        // 解码 payload
        $payload = base64_decode(strtr($parts[1], '-_', '+/'));
        $claims = json_decode($payload, true);

        if (json_last_error() !== JSON_ERROR_NONE || empty($claims)) {
            error_log('OIDC: 无法解析 ID Token payload');
            return false;
        }

        // 验证必需的声明
        if (empty($claims['sub']) || empty($claims['iss'])) {
            error_log('OIDC: ID Token 缺少必需的声明');
            return false;
        }

        // 验证 issuer
        if (!empty($pluginConfig->discoveryUrl)) {
            $discoveryData = $this->getDiscoveryData($pluginConfig->discoveryUrl);
            if ($discoveryData && isset($discoveryData['issuer'])) {
                if ($claims['iss'] !== $discoveryData['issuer']) {
                    error_log('OIDC: ID Token issuer 不匹配');
                    return false;
                }
            }
        }

        // 验证 audience（可能是字符串或数组）
        if (empty($claims['aud'])) {
            error_log('OIDC: ID Token 缺少 audience');
            return false;
        }

        $audValid = false;
        if (is_array($claims['aud'])) {
            // audience 是数组，检查是否包含 client_id
            $audValid = in_array($pluginConfig->clientId, $claims['aud'], true);
        } else {
            // audience 是字符串，直接比较
            $audValid = ($claims['aud'] === $pluginConfig->clientId);
        }

        if (!$audValid) {
            error_log('OIDC: ID Token audience 不匹配');
            return false;
        }

        // 验证过期时间
        if (empty($claims['exp']) || $claims['exp'] < time()) {
            error_log('OIDC: ID Token 已过期');
            return false;
        }

        // 验证 issued at 时间（防止使用未来的 token）
        if (!empty($claims['iat']) && $claims['iat'] > time() + 60) {
            error_log('OIDC: ID Token iat 无效');
            return false;
        }

        // 验证 nonce（防止重放攻击）
        if (!$this->verifyNonce(isset($claims['nonce']) ? $claims['nonce'] : null)) {
            error_log('OIDC: Nonce 验证失败');
            return false;
        }

        // 返回用户信息
        return $claims;
    }

    /**
     * 验证 JWT 签名
     * 
     * @param string $idToken 完整的 ID Token
     * @param array $parts JWT 的三个部分
     * @return bool 签名是否有效
     */
    private function verifyJwtSignature($idToken, $parts)
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 解码 header
        $header = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true);
        if (json_last_error() !== JSON_ERROR_NONE || empty($header['alg'])) {
            error_log('OIDC: 无法解析 JWT header');
            return false;
        }

        // 只允许安全的签名算法
        $allowedAlgorithms = array('RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512');
        if (!in_array($header['alg'], $allowedAlgorithms, true)) {
            error_log('OIDC: 不支持的签名算法: ' . $header['alg']);
            return false;
        }

        // 获取 JWKS（JSON Web Key Set）
        $jwks = $this->getJwks();
        if (empty($jwks)) {
            error_log('OIDC: 无法获取 JWKS');
            return false;
        }

        // 查找匹配的密钥
        $kid = isset($header['kid']) ? $header['kid'] : null;
        $publicKey = $this->findPublicKey($jwks, $kid, $header['alg']);

        if (empty($publicKey)) {
            error_log('OIDC: 未找到匹配的公钥');
            return false;
        }

        // 验证签名
        $signatureInput = $parts[0] . '.' . $parts[1];
        $signature = base64_decode(strtr($parts[2], '-_', '+/'));

        $algorithm = $this->getOpenSSLAlgorithm($header['alg']);
        if (empty($algorithm)) {
            error_log('OIDC: 无法映射签名算法');
            return false;
        }

        $result = openssl_verify($signatureInput, $signature, $publicKey, $algorithm);

        return $result === 1;
    }

    /**
     * 获取 JWKS（JSON Web Key Set）
     * 
     * @return array|false JWKS 数据或 false
     */
    private function getJwks()
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 确保 session 已启动
        $this->startSession();

        // 检查缓存
        $cacheKey = 'oidc_jwks';
        if (isset($_SESSION[$cacheKey])) {
            $data = $_SESSION[$cacheKey];
            if ($data && isset($data['expires_at']) && $data['expires_at'] > time()) {
                return $data['data'];
            }
        }

        // 获取 JWKS URI
        $discoveryData = $this->getDiscoveryData($pluginConfig->discoveryUrl);
        if (empty($discoveryData['jwks_uri'])) {
            return false;
        }

        // 获取 JWKS
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $discoveryData['jwks_uri']);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_TIMEOUT, 10);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($httpCode != 200 || empty($response)) {
            return false;
        }

        $jwks = json_decode($response, true);
        if (json_last_error() !== JSON_ERROR_NONE || empty($jwks['keys'])) {
            return false;
        }

        // 缓存 JWKS（1 小时）
        $_SESSION[$cacheKey] = array(
            'data' => $jwks,
            'expires_at' => time() + 3600
        );

        return $jwks;
    }

    /**
     * 查找匹配的公钥
     * 
     * @param array $jwks JWKS 数据
     * @param string|null $kid Key ID
     * @param string $alg 算法
     * @return string|false 公钥或 false
     */
    private function findPublicKey($jwks, $kid, $alg)
    {
        if (empty($jwks['keys'])) {
            return false;
        }

        foreach ($jwks['keys'] as $key) {
            // 检查 kid（如果提供）
            if ($kid !== null && isset($key['kid']) && $key['kid'] !== $kid) {
                continue;
            }

            // 检查算法
            if (isset($key['alg']) && $key['alg'] !== $alg) {
                continue;
            }

            // 检查用途
            if (isset($key['use']) && $key['use'] !== 'sig') {
                continue;
            }

            // 只支持 RSA 密钥
            if ($key['kty'] !== 'RSA') {
                continue;
            }

            // 构建 PEM 格式的公钥
            if (empty($key['n']) || empty($key['e'])) {
                continue;
            }

            return $this->buildRsaPublicKey($key['n'], $key['e']);
        }

        return false;
    }

    /**
     * 构建 RSA 公钥（PEM 格式）
     * 
     * @param string $n Base64url 编码的模数
     * @param string $e Base64url 编码的指数
     * @return string PEM 格式的公钥
     */
    private function buildRsaPublicKey($n, $e)
    {
        $n = base64_decode(strtr($n, '-_', '+/'));
        $e = base64_decode(strtr($e, '-_', '+/'));

        // 构建 ASN.1 序列
        $modulus = $this->encodeAsn1Length(strlen($n)) . $n;
        $exponent = $this->encodeAsn1Length(strlen($e)) . $e;

        $sequence = chr(0x02) . $modulus . chr(0x02) . $exponent;
        $sequence = chr(0x30) . $this->encodeAsn1Length(strlen($sequence)) . $sequence;

        // RSA 公钥的 OID
        $oid = pack('H*', '300d06092a864886f70d0101010500');
        $bitString = chr(0x00) . $sequence;
        $bitString = chr(0x03) . $this->encodeAsn1Length(strlen($bitString)) . $bitString;

        $publicKey = $oid . $bitString;
        $publicKey = chr(0x30) . $this->encodeAsn1Length(strlen($publicKey)) . $publicKey;

        // 转换为 PEM 格式
        $pem = "-----BEGIN PUBLIC KEY-----\n";
        $pem .= chunk_split(base64_encode($publicKey), 64, "\n");
        $pem .= "-----END PUBLIC KEY-----\n";

        return $pem;
    }

    /**
     * ASN.1 长度编码
     * 
     * @param int $length 长度
     * @return string 编码后的长度
     */
    private function encodeAsn1Length($length)
    {
        if ($length < 128) {
            return chr($length);
        }

        $encoded = '';
        $temp = $length;
        while ($temp > 0) {
            $encoded = chr($temp & 0xFF) . $encoded;
            $temp >>= 8;
        }

        return chr(0x80 | strlen($encoded)) . $encoded;
    }

    /**
     * 获取 OpenSSL 签名算法
     * 
     * @param string $alg JWT 算法
     * @return int|false OpenSSL 算法常量或 false
     */
    private function getOpenSSLAlgorithm($alg)
    {
        $algorithms = array(
            'RS256' => OPENSSL_ALGO_SHA256,
            'RS384' => OPENSSL_ALGO_SHA384,
            'RS512' => OPENSSL_ALGO_SHA512,
        );

        return isset($algorithms[$alg]) ? $algorithms[$alg] : false;
    }

    /**
     * 获取 OIDC 发现文档数据
     * 
     * @param string $discoveryUrl 发现文档 URL
     * @return array|false 发现文档数据或 false
     */
    private function getDiscoveryData($discoveryUrl)
    {
        // 确保 session 已启动
        $this->startSession();

        // 检查是否有缓存
        $cacheKey = 'oidc_discovery_' . md5($discoveryUrl);

        if (isset($_SESSION[$cacheKey])) {
            $data = $_SESSION[$cacheKey];
            if ($data && isset($data['expires_at']) && $data['expires_at'] > time()) {
                return $data['data'];
            }
        }

        // 获取发现文档
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $discoveryUrl);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_TIMEOUT, 10);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 5);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlError = curl_error($ch);
        curl_close($ch);

        if ($httpCode != 200 || empty($response)) {
            if (!empty($curlError)) {
                error_log('OIDC: 获取发现文档失败 - ' . $curlError);
            }
            return false;
        }

        $discoveryData = json_decode($response, true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            return false;
        }

        // 缓存数据到 Session（1 小时）
        $_SESSION[$cacheKey] = array(
            'data' => $discoveryData,
            'expires_at' => time() + 3600
        );

        return $discoveryData;
    }

    // ==================== 私有验证和工具方法 ====================

    /**
     * 验证 State 参数
     * 
     * @param string $state 接收到的 state 值
     * @return bool 验证是否通过
     */
    private function verifyState($state)
    {
        // 确保 session 已启动
        $this->startSession();

        if (empty($state)) {
            return false;
        }

        // 从 Session 中获取存储的 state
        if (empty($_SESSION['oidc_state'])) {
            return false;
        }

        $storedStateData = $_SESSION['oidc_state'];
        if (!is_array($storedStateData) || empty($storedStateData['value'])) {
            return false;
        }

        // 检查是否过期
        if (time() > $storedStateData['expires_at']) {
            unset($_SESSION['oidc_state']);
            return false;
        }

        // 比较 state 值（使用时间安全的比较方法）
        $isValid = hash_equals($storedStateData['value'], $state);

        // 验证后删除 state（一次性使用）
        unset($_SESSION['oidc_state']);

        return $isValid;
    }

    /**
     * 验证 Nonce 参数
     * 
     * @param string|null $nonce 接收到的 nonce 值
     * @return bool 验证是否通过
     */
    private function verifyNonce($nonce)
    {
        // 确保 session 已启动
        $this->startSession();

        if (empty($nonce)) {
            return false;
        }

        // 从 Session 中获取存储的 nonce
        if (empty($_SESSION['oidc_nonce'])) {
            return false;
        }

        $storedNonceData = $_SESSION['oidc_nonce'];
        if (!is_array($storedNonceData) || empty($storedNonceData['value'])) {
            return false;
        }

        // 检查是否过期
        if (time() > $storedNonceData['expires_at']) {
            unset($_SESSION['oidc_nonce']);
            return false;
        }

        // 比较 nonce 值（使用时间安全的比较方法）
        $isValid = hash_equals($storedNonceData['value'], $nonce);

        // 验证后删除 nonce（一次性使用）
        unset($_SESSION['oidc_nonce']);

        return $isValid;
    }

    /**
     * 启动 Session
     */
    private function startSession()
    {
        if (session_status() === PHP_SESSION_NONE) {
            // 设置安全的 Session 配置
            ini_set('session.cookie_httponly', 1);
            ini_set('session.use_only_cookies', 1);
            ini_set('session.cookie_samesite', 'Lax');

            // 如果是 HTTPS，设置 secure 标志
            if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
                ini_set('session.cookie_secure', 1);
            }

            session_start();
        }
    }

    /**
     * 显示登录错误信息并退出
     * 
     * @param string $message 错误信息
     */
    private function loginError($message)
    {
        // 清理敏感的 Session 数据
        $this->startSession();
        unset($_SESSION['oidc_state']);
        unset($_SESSION['oidc_nonce']);

        $errorMessage = $message;
        include dirname(__FILE__) . '/error.php';
        exit;
    }

    /**
     * 检查是否使用 HTTPS（生产环境建议）
     */
    private function checkHttps()
    {
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https')
            || (!empty($_SERVER['HTTP_X_FORWARDED_SSL']) && $_SERVER['HTTP_X_FORWARDED_SSL'] === 'on');

        if (!$isHttps) {
            // 只记录警告，不阻止访问（因为开发环境可能使用 HTTP）
            error_log('OIDC 警告: 建议在 HTTPS 环境下使用 OIDC 登录');
        }
    }

}
