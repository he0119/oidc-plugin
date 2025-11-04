<?php
/**
 * OIDC 绑定管理面板
 * 
 * @package OidcTypecho
 * @author 萧瑟
 * @version 1.3.0
 */

if (!defined('__TYPECHO_ROOT_DIR__'))
    exit;

// 引入公共文件
include 'common.php';
include 'header.php';
include 'menu.php';

// 获取当前用户
$user = Typecho_Widget::widget('Widget_User');
if (!$user->hasLogin()) {
    Typecho_Response::getInstance()->redirect(Typecho_Common::url('admin/login.php', $options->index));
    exit;
}

// 获取配置
$options = Typecho_Widget::widget('Widget_Options');
$pluginConfig = $options->plugin('OidcTypecho');
$db = Typecho_Db::get();
$prefix = $db->getPrefix();

// 处理解绑操作
if (isset($_POST['action']) && $_POST['action'] === 'unbind') {
    Typecho_Widget::widget('Widget_Security')->protect();

    $bindingId = isset($_POST['binding_id']) ? intval($_POST['binding_id']) : 0;

    if ($bindingId > 0) {
        try {
            // 确保只能解绑自己的账户
            $db->query(
                $db->delete($prefix . 'oidc_bindings')
                    ->where('id = ?', $bindingId)
                    ->where('uid = ?', $user->uid)
            );

            Typecho_Widget::widget('Widget_Notice')->set(_t('解绑成功'), 'success');
        } catch (Exception $e) {
            Typecho_Widget::widget('Widget_Notice')->set(_t('解绑失败: ') . $e->getMessage(), 'error');
        }
    }

    // 重定向回当前页面
    Typecho_Response::getInstance()->redirect(Typecho_Common::url('extending.php?panel=OidcTypecho%2FPanel.php', $options->index));
    exit;
}

// 获取当前用户的所有绑定
$bindings = $db->fetchAll(
    $db->select()->from($prefix . 'oidc_bindings')
        ->where('uid = ?', $user->uid)
        ->order('created_at', Typecho_Db::SORT_DESC)
);

// 获取系统名称
$systemName = !empty($pluginConfig->oidcSystemName) ? $pluginConfig->oidcSystemName : 'OIDC';
?>

<div class="main">
    <div class="body container">
        <?php include 'page-title.php'; ?>
        <div class="row typecho-page-main" role="main">
            <div class="col-mb-12">
                <div class="typecho-page-title">
                    <h2><?php _e('%s 账户绑定管理', $systemName); ?></h2>
                </div>

                <div class="row typecho-page-main">
                    <div class="col-mb-12 col-tb-8 col-tb-offset-2">

                        <?php Typecho_Widget::widget('Widget_Notice')->to($notice); ?>
                        <?php if ($notice->have()): ?>
                            <div class="message <?php echo $notice->type; ?>">
                                <?php echo $notice->message; ?>
                            </div>
                        <?php endif; ?>

                        <div class="typecho-table-wrap">
                            <table class="typecho-list-table">
                                <colgroup>
                                    <col width="25%" />
                                    <col width="35%" />
                                    <col width="20%" />
                                    <col width="20%" />
                                </colgroup>
                                <thead>
                                    <tr>
                                        <th><?php _e('身份提供商'); ?></th>
                                        <th><?php _e('用户标识'); ?></th>
                                        <th><?php _e('绑定时间'); ?></th>
                                        <th><?php _e('操作'); ?></th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php if (empty($bindings)): ?>
                                        <tr>
                                            <td colspan="4" style="text-align: center; padding: 30px;">
                                                <p style="color: #999;"><?php _e('暂无绑定的 %s 账户', $systemName); ?></p>
                                                <p style="margin-top: 15px;">
                                                    <a href="<?php echo Typecho_Common::url('/oidc/login', $options->index); ?>"
                                                        class="btn primary">
                                                        <?php _e('绑定 %s 账户', $systemName); ?>
                                                    </a>
                                                </p>
                                            </td>
                                        </tr>
                                    <?php else: ?>
                                        <?php foreach ($bindings as $binding): ?>
                                            <tr>
                                                <td>
                                                    <span title="<?php echo htmlspecialchars($binding['iss']); ?>">
                                                        <?php
                                                        // 简化显示 issuer
                                                        $iss = $binding['iss'];
                                                        $issDisplay = parse_url($iss, PHP_URL_HOST);
                                                        if (empty($issDisplay)) {
                                                            $issDisplay = $iss;
                                                        }
                                                        echo htmlspecialchars($issDisplay);
                                                        ?>
                                                    </span>
                                                </td>
                                                <td>
                                                    <code><?php echo htmlspecialchars($binding['sub']); ?></code>
                                                </td>
                                                <td>
                                                    <?php echo date('Y-m-d H:i:s', $binding['created_at']); ?>
                                                </td>
                                                <td>
                                                    <form method="post" style="display: inline;">
                                                        <input type="hidden" name="action" value="unbind" />
                                                        <input type="hidden" name="binding_id"
                                                            value="<?php echo $binding['id']; ?>" />
                                                        <button type="submit" class="btn btn-xs warn"
                                                            onclick="return confirm('<?php _e('确定要解绑此账户吗？'); ?>');">
                                                            <?php _e('解绑'); ?>
                                                        </button>
                                                    </form>
                                                </td>
                                            </tr>
                                        <?php endforeach; ?>
                                        <tr>
                                            <td colspan="4" style="text-align: center; padding: 20px; background: #f9f9f9;">
                                                <a href="<?php echo Typecho_Common::url('/oidc/login', $options->index); ?>"
                                                    class="btn">
                                                    <?php _e('绑定新的 %s 账户', $systemName); ?>
                                                </a>
                                            </td>
                                        </tr>
                                    <?php endif; ?>
                                </tbody>
                            </table>
                        </div>

                        <div
                            style="margin-top: 30px; padding: 15px; background: #f0f6ff; border-left: 4px solid #467fcf; border-radius: 3px;">
                            <h4 style="margin-top: 0;"><?php _e('说明'); ?></h4>
                            <ul style="margin: 0; padding-left: 20px;">
                                <li><?php _e('绑定 %s 账户后，可以使用该账户快速登录', $systemName); ?></li>
                                <li><?php _e('一个 Typecho 账户可以绑定多个 %s 账户', $systemName); ?></li>
                                <li><?php _e('解绑后，将无法使用该 %s 账户登录，但不影响其他登录方式', $systemName); ?></li>
                            </ul>
                        </div>

                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php
include 'copyright.php';
include 'common-js.php';
include 'footer.php';
?>

