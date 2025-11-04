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
    // 实现Widget_ActionInterface接口的action方法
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

    /**
     * 登录跳转
     */
    public function login()
    {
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
     * 显示登录错误信息并退出
     * 
     * @param string $message 错误信息
     */
    private function loginError($message)
    {
        echo '<h2>登录错误</h2>';
        echo '<p>' . htmlspecialchars($message) . '</p>';
        echo '<p><a href="' . Typecho_Common::url('/', $this->options->index) . '">返回首页</a></p>';
        exit;
    }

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
                // 找到绑定，直接登录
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
                $this->showBindingPage($userInfo);
            }
        } catch (Exception $e) {
            error_log('OIDC Sub 绑定登录错误: ' . $e->getMessage());
            $this->loginError('登录过程中发生错误，请稍后重试');
        }
    }

    /**
     * 显示绑定页面
     * 
     * @param array $userInfo 用户信息
     */
    private function showBindingPage($userInfo)
    {
        // 将用户信息临时存储到 Session
        $this->startSession();
        $_SESSION['oidc_pending_bind'] = array(
            'userInfo' => $userInfo,
            'expires_at' => time() + 600 // 10 分钟有效期
        );

        // 显示绑定页面
        echo '<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>绑定账户</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background-color: #f5f5f5;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            padding: 20px;
        }
        .container {
            background: white;
            padding: 40px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            max-width: 400px;
            width: 100%;
        }
        h2 {
            margin: 0 0 20px;
            color: #333;
        }
        .info {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 4px;
            margin-bottom: 20px;
            color: #666;
        }
        .form-group {
            margin-bottom: 20px;
        }
        label {
            display: block;
            margin-bottom: 8px;
            color: #333;
            font-weight: 500;
        }
        input[type="text"],
        input[type="password"] {
            width: 100%;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            font-size: 14px;
            box-sizing: border-box;
        }
        input[type="text"]:focus,
        input[type="password"]:focus {
            outline: none;
            border-color: #4CAF50;
        }
        button {
            width: 100%;
            padding: 12px;
            background: #4CAF50;
            color: white;
            border: none;
            border-radius: 4px;
            font-size: 16px;
            cursor: pointer;
            transition: background 0.3s;
        }
        button:hover {
            background: #45a049;
        }
        .error {
            color: #d32f2f;
            margin-top: 10px;
            font-size: 14px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h2>绑定 OIDC 账户</h2>
        <div class="info">
            <p>您是第一次使用 OIDC 登录，需要绑定一个已有的 Typecho 账户。</p>
            <p><strong>Issuer：</strong>' . htmlspecialchars($userInfo['iss']) . '</p>
            <p><strong>Subject：</strong>' . htmlspecialchars($userInfo['sub']) . '</p>
        </div>
        <form method="post" action="' . Typecho_Common::url('/oidc/bind', $this->options->index) . '">
            <div class="form-group">
                <label for="username">Typecho 用户名</label>
                <input type="text" id="username" name="username" required>
            </div>
            <div class="form-group">
                <label for="password">Typecho 密码</label>
                <input type="password" id="password" name="password" required>
            </div>
            <button type="submit">绑定账户</button>
        </form>
    </div>
</body>
</html>';
        exit;
    }

    /**
     * 处理账户绑定
     */
    public function bind()
    {
        // 检查 Session 中是否有待绑定的用户信息
        $this->startSession();

        if (empty($_SESSION['oidc_pending_bind'])) {
            $this->loginError('绑定会话已过期，请重新登录');
        }

        $pendingData = $_SESSION['oidc_pending_bind'];

        // 检查是否过期
        if (time() > $pendingData['expires_at']) {
            unset($_SESSION['oidc_pending_bind']);
            $this->loginError('绑定会话已过期，请重新登录');
        }

        $userInfo = $pendingData['userInfo'];
        $username = $this->request->get('username');
        $password = $this->request->get('password');

        if (empty($username) || empty($password)) {
            $this->loginError('用户名和密码不能为空');
        }

        // 验证用户名和密码
        try {
            $user = Typecho_Widget::widget('Widget_User');
            $db = Typecho_Db::get();

            // 查找用户
            $userData = $db->fetchRow(
                $db->select()->from('typecho_users')
                    ->where('name = ?', $username)
            );

            if (!$userData) {
                $this->loginError('用户名或密码错误');
            }

            // 验证密码
            $hashValidate = Typecho_Common::hashValidate($password, $userData['password']);
            if (!$hashValidate) {
                $this->loginError('用户名或密码错误');
            }

            // 验证通过，创建绑定
            $prefix = $db->getPrefix();

            // 检查是否已经绑定（使用 iss + sub 组合）
            $existingBinding = $db->fetchRow(
                $db->select()->from($prefix . 'oidc_bindings')
                    ->where('iss = ?', $userInfo['iss'])
                    ->where('sub = ?', $userInfo['sub'])
            );

            if ($existingBinding) {
                $this->loginError('该 OIDC 账户已被绑定');
            }

            // 创建绑定
            $db->query(
                $db->insert($prefix . 'oidc_bindings')
                    ->rows(array(
                        'uid' => $userData['uid'],
                        'iss' => $userInfo['iss'],
                        'sub' => $userInfo['sub'],
                        'created_at' => time()
                    ))
            );

            // 清除待绑定数据
            unset($_SESSION['oidc_pending_bind']);

            // 登录用户
            $user->simpleLogin($userData['uid'], false);

            if ($user->hasLogin()) {
                // 登录成功，跳转到后台
                $adminUrl = Typecho_Common::url('admin/', $this->options->index);
                $this->response->redirect($adminUrl);
            } else {
                $this->loginError('登录失败，请重试');
            }

        } catch (Exception $e) {
            error_log('OIDC 绑定错误: ' . $e->getMessage());
            $this->loginError('绑定过程中发生错误: ' . $e->getMessage());
        }
    }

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

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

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

        // 解码 payload
        $payload = base64_decode(strtr($parts[1], '-_', '+/'));
        $claims = json_decode($payload, true);

        if (json_last_error() !== JSON_ERROR_NONE || empty($claims)) {
            error_log('OIDC: 无法解析 ID Token payload');
            return false;
        }

        // 验证必需的声明
        if (empty($claims['sub']) || empty($claims['iss'])) {
            error_log('OIDC: ID Token 缺少必需的声明 (sub 或 iss)');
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
            $audValid = in_array($pluginConfig->clientId, $claims['aud']);
        } else {
            // audience 是字符串，直接比较
            $audValid = ($claims['aud'] === $pluginConfig->clientId);
        }

        if (!$audValid) {
            error_log('OIDC: ID Token audience 不匹配。期望: ' . $pluginConfig->clientId . ', 实际: ' . json_encode($claims['aud']));
            return false;
        }

        // 验证过期时间
        if (empty($claims['exp']) || $claims['exp'] < time()) {
            error_log('OIDC: ID Token 已过期');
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

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($httpCode != 200 || empty($response)) {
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


    /**
     * 启动 Session
     */
    private function startSession()
    {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
    }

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

}
