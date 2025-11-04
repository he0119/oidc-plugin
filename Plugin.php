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
        // 添加登录链接
        //Typecho_Plugin::factory('Widget_Archive')->bottom = array('OidcTypecho_Plugin', 'renderLoginButton');
        return _t('插件已激活，请配置 OAuth2 参数');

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

        // 添加用户名映射配置
        $usernameMapping = new Typecho_Widget_Helper_Form_Element_Textarea(
            'usernameMapping',
            null,
            "",
            _t('用户名映射规则'),
            _t('格式：OAuth2 用户名=Typecho 用户名，每行一个规则。例如：admin=zhangsan')
        );
        $form->addInput($usernameMapping);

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
