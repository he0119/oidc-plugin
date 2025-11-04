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

        // 生成 state 参数
        $state = bin2hex(random_bytes(16));

        // 将 state 存储到 Session 中，有效期 5 分钟
        $_SESSION['oidc_state'] = array(
            'value' => $state,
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

        // 获取 token
        $token = $this->getAccessToken($code, $state);

        if (empty($token)) {
            $this->loginError('获取访问令牌失败');
        }

        // 获取用户信息
        $userInfo = $this->getUserInfo($token);
        if (empty($userInfo)) {
            $this->loginError('获取用户信息失败');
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
        // 这里需要根据实际返回的用户信息结构来调整
        // 假设用户信息中包含唯一标识字段 username
        // https://github.com/tailscale/tsidp/blob/c6deaa84701d34a05d4532342af9305c2890cceb/server/userinfo.go#L23
        // FIXME: 应该使用 preferred_username，但是 tsidp 目前没有返回这个字段而是返回的 username
        if (empty($userInfo['username'])) {
            $this->loginError('用户信息不完整');
        }

        $username = $userInfo['username'];

        // 使用数组映射处理用户名
        $username = $this->mapUsername($username);

        try {
            // 尝试获取用户
            $user = Typecho_Widget::widget('Widget_User');
            $db = Typecho_Db::get();
            $query = $db->select()->from('typecho_users')
                ->where('name = ?', $username);

            $result = $db->fetchRow($query);

            if ($result) {
                // 用户存在，通过用户 ID 直接登录（无需密码）
                $user->simpleLogin($result['uid'], false);
                if ($user->hasLogin()) {
                    // 登录成功，跳转到首页
                    $adminUrl = Typecho_Common::url('admin/', $this->options->index);
                    $this->response->redirect($adminUrl);
                } else {
                    $this->loginError('登录失败，请重试');
                }

            } else {
                // 用户不存在
                $this->loginError('登录失败，请联系管理员');
            }
        } catch (Exception $e) {
            // 记录详细错误到日志
            error_log('OIDC 登录错误: ' . $e->getMessage());
            $this->loginError('登录过程中发生错误，请稍后重试');
        }
    }

    /**
     * 获取访问令牌
     * 
     * @param string $code 授权码
     * @return string|false 访问令牌或false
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
            //'scope'=>'all',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'scope' => $pluginConfig->scope
        );

        //var_dump($postData);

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

        if (json_last_error() !== JSON_ERROR_NONE || empty($responseData['access_token'])) {
            return false;
        }

        return $responseData['access_token'];
    }

    /**
     * 获取用户信息
     * 
     * @param string $token 访问令牌
     * @return array|false 用户信息数组或false
     */
    private function getUserInfo($token)
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 确定用户信息端点 URL
        if (!empty($pluginConfig->discoveryUrl)) {
            $discoveryData = $this->getDiscoveryData($pluginConfig->discoveryUrl);
            if ($discoveryData && isset($discoveryData['userinfo_endpoint'])) {
                $userInfoUrl = $discoveryData['userinfo_endpoint'];
            } else {
                return false;
            }
        } else {
            $userInfoUrl = rtrim($pluginConfig->oauthUrl, '/') . '/oauth2/userinfo';
        }

        // 构建请求头
        $headers = array(
            'Authorization: Bearer ' . $token
        );

        // 发送请求
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $userInfoUrl);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);


        if ($httpCode != 200 || empty($response)) {
            return false;
        }

        $userInfo = json_decode($response, true);


        if (json_last_error() !== JSON_ERROR_NONE || empty($userInfo)) {
            return false;
        }

        return $userInfo;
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

    /**
     * 用户名映射处理
     * 
     * @param string $oauthUsername OAuth2 返回的用户名
     * @return string 映射后的用户名
     */
    private function mapUsername($oauthUsername)
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 获取用户名映射配置
        $mappingConfig = !empty($pluginConfig->usernameMapping) ? $pluginConfig->usernameMapping : '';

        if (empty($mappingConfig)) {
            // 如果没有配置映射规则，返回原用户名
            return $oauthUsername;
        }

        // 将配置字符串转换为数组
        $mappingLines = explode("\n", $mappingConfig);
        $usernameMapping = array();

        foreach ($mappingLines as $line) {
            $line = trim($line);
            if (empty($line) || strpos($line, '=') === false) {
                continue; // 跳过空行或格式不正确的行
            }

            list($oauthName, $typechoName) = explode('=', $line, 2);
            $oauthName = trim($oauthName);
            $typechoName = trim($typechoName);

            if (!empty($oauthName) && !empty($typechoName)) {
                $usernameMapping[$oauthName] = $typechoName;
            }
        }

        // 检查是否有匹配的映射规则
        if (isset($usernameMapping[$oauthUsername])) {
            return $usernameMapping[$oauthUsername];
        }

        // 如果没有匹配的规则，返回原用户名
        return $oauthUsername;
    }

}
