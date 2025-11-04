<?php
/**
 * OidcTypechoPlugin 插件
 * 
 * @package OidcTypecho
 * @author 萧瑟
 * @version 1.3.0
 * @link https://blog.yanqingshan.com
 * 
 * 历史版本
 * version 1.3.0 at 2025-11-04
 * 修复一些安全性问题
 * 优化加载速度
 */
class OidcTypecho_Plugin implements Typecho_Plugin_Interface
{
    /**
     * 激活插件方法
     * 
     * @access public
     * @return string
     * @throws Typecho_Plugin_Exception
     */
    public static function activate()
    {
        // 注册路由 - Typecho 1.2.1 兼容方式
        Helper::addRoute('oidc_login', '/oidc/login', 'OidcTypecho_Action', 'login');
        Helper::addRoute('oidc_callback', '/oidc/callback', 'OidcTypecho_Action', 'callback');
        Helper::addRoute('oidc_unbind', '/oidc/unbind', 'OidcTypecho_Action', 'unbind');

        // 创建 OIDC 绑定表
        self::createBindingTable();

        // 添加用户登录成功后的钩子，用于检查是否有待绑定的 OIDC 账户
        Typecho_Plugin::factory('Widget_User')->loginSucceed = array('OidcTypecho_Plugin', 'onLoginSucceed');

        // 添加管理面板
        Helper::addPanel(1, 'OidcTypecho/Panel.php', _t('OIDC 绑定'), _t('管理 OIDC 账户绑定'), 'subscriber');

        // 添加登录链接
        //Typecho_Plugin::factory('Widget_Archive')->bottom = array('OidcTypecho_Plugin', 'renderLoginButton');
        return _t('插件已激活，请配置 OAuth2 参数');
    }

    /**
     * 创建 OIDC 绑定表
     * 
     * @access private
     * @throws Typecho_Plugin_Exception
     */
    private static function createBindingTable()
    {
        $db = Typecho_Db::get();
        $prefix = $db->getPrefix();
        $adapter = $db->getAdapterName();

        // 检查表是否已存在
        $tableName = $prefix . 'oidc_bindings';

        // 根据不同的数据库适配器创建表
        if (strpos($adapter, 'Mysql') !== false || strpos($adapter, 'Pdo_Mysql') !== false) {
            // MySQL
            $sql = "CREATE TABLE IF NOT EXISTS `{$tableName}` (
                `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
                `uid` int(10) unsigned NOT NULL,
                `iss` varchar(255) NOT NULL COMMENT 'OIDC Issuer（身份提供商标识）',
                `sub` varchar(255) NOT NULL COMMENT 'OIDC Subject（用户标识）',
                `created_at` int(10) unsigned NOT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `iss_sub` (`iss`, `sub`),
                KEY `uid` (`uid`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;";
        } elseif (strpos($adapter, 'SQLite') !== false || strpos($adapter, 'Pdo_SQLite') !== false) {
            // SQLite
            $sql = "CREATE TABLE IF NOT EXISTS `{$tableName}` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT,
                `uid` INTEGER NOT NULL,
                `iss` TEXT NOT NULL,
                `sub` TEXT NOT NULL,
                `created_at` INTEGER NOT NULL,
                UNIQUE(`iss`, `sub`)
            );";
        } elseif (strpos($adapter, 'Pgsql') !== false || strpos($adapter, 'Pdo_Pgsql') !== false) {
            // PostgreSQL
            $sql = "CREATE TABLE IF NOT EXISTS {$tableName} (
                id SERIAL PRIMARY KEY,
                uid INTEGER NOT NULL,
                iss VARCHAR(255) NOT NULL,
                sub VARCHAR(255) NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(iss, sub)
            );";
        } else {
            throw new Typecho_Plugin_Exception(_t('不支持的数据库类型'));
        }

        try {
            $db->query($sql);
        } catch (Exception $e) {
            throw new Typecho_Plugin_Exception(_t('创建 OIDC 绑定表失败: ') . $e->getMessage());
        }
    }

    /**
     * 禁用插件方法
     * 
     * @access public
     * @return string
     */
    public static function deactivate()
    {
        // 移除路由
        Helper::removeRoute('oidc_login');
        Helper::removeRoute('oidc_callback');
        Helper::removeRoute('oidc_unbind');

        // 移除管理面板
        Helper::removePanel(1, 'OidcTypecho/Panel.php');

        // 注意：不删除绑定表，以保留用户绑定数据
        // 如需删除，可在此添加删除表的代码

        return _t('插件已禁用');
    }

    /**
     * 获取插件配置面板
     * 
     * @access public
     * @param Typecho_Widget_Helper_Form $form 配置面板
     */
    public static function config(Typecho_Widget_Helper_Form $form)
    {
        // 添加 OIDC 发现文档 URL 配置
        $discoveryUrl = new Typecho_Widget_Helper_Form_Element_Text(
            'discoveryUrl',
            null,
            '',
            _t('OIDC 发现文档 URL'),
            _t('例如: https://your-oidc-provider/.well-known/openid_configuration<br/>配置此项后，其他 URL 将自动获取')
        );
        $form->addInput($discoveryUrl);


        $oidcSystemName = new Typecho_Widget_Helper_Form_Element_Text(
            'oidcSystemName',
            null,
            '',
            _t('OIDC 系统名称'),
            _t('例如: IAM、CAS')
        );
        $form->addInput($oidcSystemName->addRule('required', _t('请输入 OIDC 系统名称')));

        // 修改 OAuth2 站点地址为可选
        $oauthUrl = new Typecho_Widget_Helper_Form_Element_Text(
            'oauthUrl',
            null,
            '',
            _t('OAuth2 站点地址（可选）'),
            _t('如果配置了发现文档 URL，此项可选。例如: https://oauth.example.com')
        );
        $form->addInput($oauthUrl);

        $clientId = new Typecho_Widget_Helper_Form_Element_Text(
            'clientId',
            null,
            '',
            _t('Client ID'),
            _t('OAuth2 客户端 ID')
        );
        $form->addInput($clientId->addRule('required', _t('请输入 Client ID')));

        $clientSecret = new Typecho_Widget_Helper_Form_Element_Text(
            'clientSecret',
            null,
            '',
            _t('Client Secret'),
            _t('OAuth2 客户端密钥')
        );
        $form->addInput($clientSecret->addRule('required', _t('请输入 Client Secret')));

        $scope = new Typecho_Widget_Helper_Form_Element_Text(
            'scope',
            null,
            'openid email profile',
            _t('Scope'),
            _t('OAuth2 作用域')
        );
        $form->addInput($scope);

    }

    /**
     * 个人用户的配置面板
     * 
     * @access public
     * @param Typecho_Widget_Helper_Form $form
     */
    public static function personalConfig(Typecho_Widget_Helper_Form $form)
    {
    }

    /**
     * 用户登录成功后的回调
     * 
     * @param Widget_User $user 用户对象
     */
    public static function onLoginSucceed($user)
    {
        // 启动 session
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }

        // 检查是否有待绑定的 OIDC 账户
        if (empty($_SESSION['oidc_pending_bind'])) {
            return;
        }

        $pendingData = $_SESSION['oidc_pending_bind'];

        // 检查是否过期
        if (time() > $pendingData['expires_at']) {
            unset($_SESSION['oidc_pending_bind']);
            return;
        }

        $userInfo = $pendingData['userInfo'];

        // 执行绑定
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
                // 已被绑定，清除待绑定数据
                unset($_SESSION['oidc_pending_bind']);
                return;
            }

            // 创建绑定
            $db->query(
                $db->insert($prefix . 'oidc_bindings')
                    ->rows(array(
                        'uid' => $user->uid,
                        'iss' => $userInfo['iss'],
                        'sub' => $userInfo['sub'],
                        'created_at' => time()
                    ))
            );

            // 添加成功提示
            Typecho_Widget::widget('Widget_Notice')->set(_t('OIDC 账户绑定成功'), 'success');

            // 清除待绑定数据
            unset($_SESSION['oidc_pending_bind']);

        } catch (Exception $e) {
            error_log('OIDC 自动绑定错误: ' . $e->getMessage());
        }
    }

    /**
     * 渲染登录按钮
     */
    public static function renderLoginButton()
    {
        $options = Typecho_Widget::widget('Widget_Options');
        $pluginConfig = $options->plugin('OidcTypecho');

        // 检查配置是否完整
        if (empty($pluginConfig->discoveryUrl) && (empty($pluginConfig->oauthUrl) || empty($pluginConfig->clientId))) {
            return;
        }

        // 构建登录 URL
        $loginUrl = $options->index . '/oidc/login';

        // 获取系统名称
        $systemName = !empty($pluginConfig->oidcSystemName) ? $pluginConfig->oidcSystemName : '单点登录';

        echo '<a href="' . $loginUrl . '">' . htmlspecialchars($systemName) . '</a>';
    }
}
